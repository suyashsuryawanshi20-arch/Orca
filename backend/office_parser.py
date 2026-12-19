"""Safe, read-only, in-memory Office document parser (XLSX, DOCX, CSV, plain text).

Security guarantees:
- IN-MEMORY ONLY (io.BytesIO): never writes uploaded files or extracted XML to disk.
- MACRO-FREE: rejects `.xlsm`, `.docm`, `.xlam`, `.dotm` and embedded `vbaProject.bin` (C11).
- XXE & ZIP-BOMB SAFE: rejects `<!DOCTYPE` / `<!ENTITY` before XML parsing, limits
  archive entry count, compressed bytes (5 MB), and total uncompressed bytes (25 MB).
- LAYOUT PRESERVING: keeps Excel rows on single pipe-delimited lines (`A | B | C`)
  grouped by sheet name, and preserves DOCX paragraph order and table rows.
"""

from __future__ import annotations

import csv
import io
import re
import zipfile
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

MAX_COMPRESSED_BYTES = 5 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 500
MAX_CELLS_PER_SHEET = 20_000

_ALLOWED_EXTENSIONS = frozenset({".xlsx", ".docx", ".csv", ".txt", ".md", ".json", ".log"})
_MACRO_EXTENSIONS = frozenset({".xlsm", ".docm", ".xlam", ".dotm", ".xlsb", ".pptm"})
_UNSAFE_XML_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_CELL_REF_RE = re.compile(r"^([A-Z]+)(\d+)$", re.IGNORECASE)

_MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_DOCX_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"


class OfficeParseError(ValueError):
    """Raised when an Office document is malformed, macro-enabled, or unsafe."""


def _safe_xml(data: bytes) -> Any:
    if _UNSAFE_XML_RE.search(data):
        raise OfficeParseError("Unsafe XML declaration (DOCTYPE/ENTITY) rejected (XXE defense)")
    try:
        return SafeET.fromstring(data)
    except (DefusedXmlException, SafeET.ParseError) as exc:
        raise OfficeParseError(f"Malformed or unsafe Office XML: {exc}") from exc


def _open_safe_zip(raw_bytes: bytes) -> zipfile.ZipFile:
    if len(raw_bytes) > MAX_COMPRESSED_BYTES:
        raise OfficeParseError(f"File exceeds {MAX_COMPRESSED_BYTES // (1024 * 1024)} MB compressed limit")
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise OfficeParseError("Invalid Office archive (not a valid ZIP/OOXML file)") from exc

    infos = zf.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        zf.close()
        raise OfficeParseError("Archive exceeds maximum entry count (zip-bomb defense)")

    total_uncompressed = 0
    for info in infos:
        lower_name = info.filename.lower()
        if "vbaproject" in lower_name or lower_name.endswith(".bin"):
            zf.close()
            raise OfficeParseError("Macro/binary VBA payload rejected (C11 read-only)")
        if ".." in info.filename.replace("\\", "/").split("/"):
            zf.close()
            raise OfficeParseError("Path traversal entry in Office archive rejected")
        total_uncompressed += max(0, info.file_size)
        if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
            zf.close()
            raise OfficeParseError("Archive exceeds uncompressed size limit (zip-bomb defense)")
    return zf


def _col_letters_to_index(col: str) -> int:
    idx = 0
    for ch in col.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _parse_shared_strings(zf: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = _safe_xml(zf.read("xl/sharedStrings.xml"))
    shared: list[str] = []
    for si in root.findall(f"{{{_MAIN_NS}}}si"):
        parts = [t.text or "" for t in si.iter(f"{{{_MAIN_NS}}}t")]
        shared.append("".join(parts))
    return shared


def _sheet_targets(zf: zipfile.ZipFile) -> list[tuple[str, str]]:
    if "xl/workbook.xml" not in zf.namelist():
        return sorted(
            (Path(name).stem, name)
            for name in zf.namelist()
            if name.startswith("xl/worksheets/sheet") and name.endswith(".xml")
        )
    wb_root = _safe_xml(zf.read("xl/workbook.xml"))
    rels: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in zf.namelist():
        rel_root = _safe_xml(zf.read("xl/_rels/workbook.xml.rels"))
        for rel in rel_root.findall(f"{{{_PKG_REL_NS}}}Relationship"):
            rid = rel.attrib.get("Id", "")
            target = rel.attrib.get("Target", "").lstrip("/")
            if not target.startswith("xl/"):
                target = f"xl/{target}"
            rels[rid] = target

    sheets: list[tuple[str, str]] = []
    for sheet in wb_root.iter(f"{{{_MAIN_NS}}}sheet"):
        name = sheet.attrib.get("name", "Sheet")
        rid = sheet.attrib.get(f"{{{_REL_NS}}}id", "")
        target = rels.get(rid)
        if target and target in zf.namelist():
            sheets.append((name, target))
    return sheets


def parse_xlsx(raw_bytes: bytes) -> dict[str, Any]:
    with _open_safe_zip(raw_bytes) as zf:
        shared = _parse_shared_strings(zf)
        sheets = _sheet_targets(zf)
        if not sheets:
            raise OfficeParseError("XLSX workbook contains no readable worksheets")

        output_lines: list[str] = []
        sheet_summaries: list[dict[str, Any]] = []

        for sheet_name, target in sheets:
            root = _safe_xml(zf.read(target))
            rows_map: dict[int, dict[int, str]] = {}
            cell_count = 0

            for row_el in root.iter(f"{{{_MAIN_NS}}}row"):
                row_num = int(row_el.attrib.get("r", len(rows_map) + 1))
                for c_el in row_el.findall(f"{{{_MAIN_NS}}}c"):
                    cell_count += 1
                    if cell_count > MAX_CELLS_PER_SHEET:
                        raise OfficeParseError(f"Sheet '{sheet_name}' exceeds {MAX_CELLS_PER_SHEET} cell limit")
                    ref = c_el.attrib.get("r", "")
                    m = _CELL_REF_RE.match(ref)
                    col_idx = _col_letters_to_index(m.group(1)) if m else len(rows_map.get(row_num, {}))
                    cell_type = c_el.attrib.get("t", "")
                    value = ""

                    if cell_type == "inlineStr":
                        parts = [t.text or "" for t in c_el.iter(f"{{{_MAIN_NS}}}t")]
                        value = "".join(parts)
                    else:
                        v_el = c_el.find(f"{{{_MAIN_NS}}}v")
                        if v_el is not None and v_el.text is not None:
                            raw_v = v_el.text
                            if cell_type == "s":
                                try:
                                    value = shared[int(raw_v)]
                                except (ValueError, IndexError):
                                    value = raw_v
                            elif cell_type == "b":
                                value = "TRUE" if raw_v == "1" else "FALSE"
                            else:
                                value = raw_v
                        else:
                            f_el = c_el.find(f"{{{_MAIN_NS}}}f")
                            if f_el is not None and f_el.text:
                                value = f"={f_el.text}"

                    clean = " ".join(value.replace("|", "/").split())
                    if clean:
                        rows_map.setdefault(row_num, {})[col_idx] = clean

            if output_lines:
                output_lines.append("")
            output_lines.append(f"[Sheet: {sheet_name}]")
            non_empty_rows = 0
            for r_num in sorted(rows_map):
                cols = rows_map[r_num]
                ordered = [cols[c] for c in sorted(cols)]
                if ordered:
                    output_lines.append(" | ".join(ordered))
                    non_empty_rows += 1
            sheet_summaries.append({"sheet": sheet_name, "rows": non_empty_rows, "cells": cell_count})

        return {
            "engine": "ooxml_xlsx_parser",
            "text": "\n".join(output_lines),
            "sheets": sheet_summaries,
        }


def parse_docx(raw_bytes: bytes) -> dict[str, Any]:
    with _open_safe_zip(raw_bytes) as zf:
        if "word/document.xml" not in zf.namelist():
            raise OfficeParseError("DOCX archive missing word/document.xml")
        root = _safe_xml(zf.read("word/document.xml"))
        body = root.find(f"{{{_DOCX_NS}}}body")
        if body is None:
            raise OfficeParseError("DOCX archive missing document body")

        lines: list[str] = []
        para_count = 0
        table_rows = 0

        for child in body:
            tag = child.tag.rsplit("}", 1)[-1]
            if tag == "p":
                text = "".join(t.text or "" for t in child.iter(f"{{{_DOCX_NS}}}t")).strip()
                if text:
                    lines.append(text)
                    para_count += 1
            elif tag == "tbl":
                for tr in child.findall(f"{{{_DOCX_NS}}}tr"):
                    cells: list[str] = []
                    for tc in tr.findall(f"{{{_DOCX_NS}}}tc"):
                        cell_txt = " ".join(
                            "".join(t.text or "" for t in p.iter(f"{{{_DOCX_NS}}}t")).strip()
                            for p in tc.findall(f"{{{_DOCX_NS}}}p")
                        ).strip()
                        if cell_txt:
                            cells.append(cell_txt.replace("|", "/"))
                    if cells:
                        lines.append(" | ".join(cells))
                        table_rows += 1

        return {
            "engine": "ooxml_docx_parser",
            "text": "\n".join(lines),
            "paragraphs": para_count,
            "table_rows": table_rows,
        }


def parse_csv_bytes(raw_bytes: bytes) -> dict[str, Any]:
    if len(raw_bytes) > MAX_COMPRESSED_BYTES:
        raise OfficeParseError("CSV exceeds 5 MB limit")
    if b"\x00" in raw_bytes:
        raise OfficeParseError("Binary NUL bytes rejected in CSV")
    text = raw_bytes.decode("utf-8", errors="replace")
    reader = csv.reader(io.StringIO(text))
    lines: list[str] = []
    for row in reader:
        cleaned = [cell.strip().replace("|", "/") for cell in row if cell.strip()]
        if cleaned:
            lines.append(" | ".join(cleaned))
    return {"engine": "csv_parser", "text": "\n".join(lines), "rows": len(lines)}


def parse_office_bytes(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    ext = Path(filename).suffix.lower()
    if ext in _MACRO_EXTENSIONS:
        raise OfficeParseError(f"Macro-enabled Office format '{ext}' is forbidden (C11 read-only)")
    if ext not in _ALLOWED_EXTENSIONS:
        raise OfficeParseError(f"Unsupported format '{ext}'. Allowed: {sorted(_ALLOWED_EXTENSIONS)}")
    if ext == ".xlsx":
        return parse_xlsx(raw_bytes)
    if ext == ".docx":
        return parse_docx(raw_bytes)
    if ext == ".csv":
        return parse_csv_bytes(raw_bytes)
    if len(raw_bytes) > MAX_COMPRESSED_BYTES:
        raise OfficeParseError("Text file exceeds 5 MB limit")
    if b"\x00" in raw_bytes:
        raise OfficeParseError("Binary NUL bytes rejected; plain text only")
    return {"engine": "plain_text_import", "text": raw_bytes.decode("utf-8", errors="replace")}
