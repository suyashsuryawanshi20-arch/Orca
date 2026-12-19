"""Structured pattern & span-cited claim extractor for Office work apps.

Learns and surfaces recurring patterns across authorized Excel sheets, Word docs,
CSVs, Slack chats, webmail, and browser tabs — every single claim carries its exact
`char_start`/`char_end` span citation (T6), `ocr_confidence` flag, and C7 untrusted
content envelope. Strictly read-only (C11): never executes actions.
"""

from __future__ import annotations

import re
from typing import Any

from backend.qa import LOW_OCR_THRESHOLD, detect_prompt_injection
from backend.security import wrap_untrusted_content

_CURRENCY_RE = re.compile(r"(?:[$€£₹]\s?\d[\d,]*(?:\.\d{1,2})?|\b\d{1,3}(?:,\d{3})+(?:\.\d{1,2})?\b)")
_DATE_RE = re.compile(
    r"\b20\d{2}-\d{2}-\d{2}\b"
    r"|\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
    r"Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2}(?:,\s*20\d{2})?\b",
    re.IGNORECASE,
)
_NOTICE_RE = re.compile(r"\b\d+\s+(?:days?|weeks?|months?)\s*(?:notice|period|window)?\b", re.IGNORECASE)
_TABLE_KV_RE = re.compile(r"^\s*([^|\n]{2,60}?)\s*\|\s*([^|\n]+)")


def extract_claims_and_patterns(corpus_entries: list[dict[str, Any]]) -> dict[str, Any]:
    claims: list[dict[str, Any]] = []
    sheet_names: list[str] = []
    counts = {
        "currency": 0,
        "date": 0,
        "table_row": 0,
        "notice_period": 0,
        "injection_warning": 0,
        "low_ocr_warning": 0,
    }
    values_by_label: dict[str, list[dict[str, Any]]] = {}

    for entry in corpus_entries:
        src = entry["source"]
        text = entry["extraction_text"]
        stored_spans = entry.get("spans", [])
        injected = detect_prompt_injection(text)

        offset = 0
        for raw_line in text.splitlines(keepends=True):
            stripped = raw_line.rstrip("\r\n")
            if stripped.strip():
                leading = len(stripped) - len(stripped.lstrip())
                clean = stripped.strip()
                c_start = offset + leading
                c_end = c_start + len(clean)
                overlapping_confs = [
                    s["ocr_confidence"]
                    for s in stored_spans
                    if s.get("ocr_confidence") is not None
                    and s["char_start"] < c_end
                    and s["char_end"] > c_start
                ]
                conf = min(overlapping_confs) if overlapping_confs else None
                low_ocr = conf is not None and conf < LOW_OCR_THRESHOLD
                if low_ocr:
                    counts["low_ocr_warning"] += 1

                if clean.startswith("[Sheet: ") and clean.endswith("]"):
                    sheet_names.append(f"{src['title']} → {clean[8:-1]}")
                    offset += len(raw_line)
                    continue

                base = {
                    "source_id": src["id"],
                    "external_id": src["external_id"],
                    "title": src["title"],
                    "kind": src["kind"],
                    "captured_at": entry["captured_at"],
                    "quote": text[c_start:c_end],
                    "char_start": c_start,
                    "char_end": c_end,
                    "ocr_confidence": conf,
                    "low_ocr_confidence": low_ocr,
                    "injection_detected": injected,
                    "untrusted_envelope": wrap_untrusted_content(
                        text[c_start:c_end], source_id=src["id"], kind=src["kind"]
                    ),
                }

                # Pipe-delimited table row pattern (Excel, CSV, DOCX table, OCR S5)
                if " | " in clean:
                    parts = [p.strip() for p in clean.split("|")]
                    counts["table_row"] += 1
                    claims.append({**base, "pattern_type": "table_row", "value": " | ".join(parts)})
                    m_kv = _TABLE_KV_RE.match(clean)
                    if m_kv:
                        label = m_kv.group(1).strip().lower()
                        val = m_kv.group(2).strip()
                        if label not in {"metric", "item", "name", "department", "sheet", "header"}:
                            values_by_label.setdefault(label, []).append(
                                {"title": src["title"], "value": val, "captured_at": entry["captured_at"], "source_id": src["id"]}
                            )

                for match in _CURRENCY_RE.findall(clean):
                    counts["currency"] += 1
                    claims.append({**base, "pattern_type": "currency", "value": match})

                for match in _DATE_RE.findall(clean):
                    counts["date"] += 1
                    claims.append({**base, "pattern_type": "date", "value": match})

                for match in _NOTICE_RE.findall(clean):
                    counts["notice_period"] += 1
                    claims.append({**base, "pattern_type": "notice_period", "value": match.strip()})

            offset += len(raw_line)

        if injected:
            counts["injection_warning"] += 1

    # Detect cross-source value conflicts for matching table row labels (e.g. same KPI in two sheets)
    conflicts: list[dict[str, Any]] = []
    for label, entries_for_label in values_by_label.items():
        unique_vals = {e["value"] for e in entries_for_label}
        if len(unique_vals) > 1:
            conflicts.append(
                {
                    "label": label,
                    "values": entries_for_label,
                    "message": f"'{label}' has different values across authorized sources: {sorted(unique_vals)}",
                }
            )

    return {
        "sources_analyzed": len(corpus_entries),
        "sheets_detected": sheet_names,
        "counts": counts,
        "conflicts": conflicts,
        "claims": claims[:200],
        "read_only": True,
    }
