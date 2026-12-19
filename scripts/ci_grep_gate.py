#!/usr/bin/env python3
"""T5: CI grep gate for ORCA Phase 1.5b.

Two checks:
1. FORBIDDEN_PATTERNS: fails if ANY scanned file contains a full-screen /
   display-level capture API (D1 / C1b) or OS input-injection API (C11).
2. CAPTURE_API_ALLOWLIST: fails if ANY file OTHER than
   `companion/src-tauri/src/capture_window.rs` imports or references OS capture
   or OCR APIs.
"""

from __future__ import annotations

import pathlib
import re
import sys

CAPTURE_ALLOWLIST = {"companion/src-tauri/src/capture_window.rs"}

FORBIDDEN_PATTERNS: list[tuple[str, str]] = [
    ("captureScreen", r"\bcaptureScreen\b"),
    ("fullscreen:true", r"fullscreen\s*:\s*true"),
    ("CGDisplayCreateImage", r"\bCGDisplayCreateImage\b"),
    ("CGDisplayStream", r"\bCGDisplayStream"),
    ("CGWindowListCreateImage", r"\bCGWindowListCreateImage\b"),
    ("kCGWindowListOptionOnScreenOnly", r"\bkCGWindowListOptionOnScreenOnly\b"),
    ("SCShareableContent_displays", r"SCShareableContent[^;\n]*displays\b"),
    ("SCK_display_filter", r"SCContentFilter\s*\([^)]*display\s*:"),
    ("BitBlt", r"\bBitBlt\b"),
    ("GetDesktopWindow", r"\bGetDesktopWindow\b"),
    ("GetDC(NULL/0)", r"\bGet(?:Window)?DC\s*\(\s*(?:NULL|nullptr|0)\s*\)"),
    ("getDisplayMedia", r"\bgetDisplayMedia\b"),
    ("desktopCapturer", r"\bdesktopCapturer\b"),
    ("screen-type-capture", r"types\s*:\s*\[[^\]]*['\"]screen['\"]"),
    ("WGC_CreateForMonitor", r"\bCreateForMonitor\b"),
    ("xcap", r"\bxcap\b"),
    ("scrap", r"\bscrap\b"),
    ("screenshots", r"\bscreenshots\b"),
    ("Monitor::all", r"\bMonitor::all\b"),
    ("ImageGrab.grab", r"\bImageGrab\.grab\b"),
    ("mss_fullscreen", r"\bmss\.mss\s*\("),
    ("pyautogui.screenshot", r"\bpyautogui\.screenshot\b"),
    ("C11_SendInput", r"\bSendInput\b"),
    ("C11_CGEventPost", r"\bCGEventPost\b"),
    ("C11_xdotool", r"\bxdotool\b"),
]

# Allowed ONLY inside CAPTURE_ALLOWLIST (`companion/src-tauri/src/capture_window.rs`).
ALLOWLISTED_CAPTURE_APIS: list[tuple[str, str]] = [
    ("windows_Graphics_Capture", r"windows::Graphics::Capture\b"),
    ("IGraphicsCaptureItemInterop", r"\bIGraphicsCaptureItemInterop\b"),
    ("Direct3D11CaptureFramePool", r"\bDirect3D11CaptureFramePool\b"),
    ("GraphicsCaptureItem", r"\bGraphicsCaptureItem\b"),
    ("CreateForWindow", r"\bCreateForWindow\b"),
    ("windows_Media_Ocr", r"windows::Media::Ocr\b"),
    ("OcrEngine", r"\bOcrEngine\b"),
    ("SCContentFilter", r"\bSCContentFilter\b"),
]

COMPILED_FORBIDDEN = [(name, re.compile(expr, re.IGNORECASE)) for name, expr in FORBIDDEN_PATTERNS]
COMPILED_ALLOWLISTED = [(name, re.compile(expr)) for name, expr in ALLOWLISTED_CAPTURE_APIS]

SCAN_DIRS = ("app", "backend", "companion", "console", "db", "extension")
SCAN_SUFFIXES = {".py", ".mjs", ".js", ".ts", ".tsx", ".rs", ".sql", ".html", ".json", ".toml", ".css"}
EXCLUDED_PARTS = {"node_modules", "__pycache__", ".git", ".venv", "dist", "build", "target"}

# Web Console / renderer static-file XSS & dynamic-exec bans.
CONSOLE_STATIC_BANS: list[tuple[str, str]] = [
    ("XSS_innerHTML", r"\.innerHTML\b"),
    ("XSS_outerHTML", r"\.outerHTML\b"),
    ("XSS_insertAdjacentHTML", r"\.insertAdjacentHTML\b"),
    ("XSS_document_write", r"\bdocument\.write\s*\("),
    ("XSS_eval", r"\beval\s*\("),
    ("XSS_new_Function", r"\bnew\s+Function\s*\("),
]
COMPILED_CONSOLE_BANS = [(name, re.compile(expr)) for name, expr in CONSOLE_STATIC_BANS]


def scan_text(text: str, rel_path: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    normalized_rel = rel_path.replace("\\", "/")
    in_allowlist = normalized_rel in CAPTURE_ALLOWLIST
    # Cargo.toml lists crate feature declarations, not Rust source imports.
    is_cargo_manifest = normalized_rel == "companion/src-tauri/Cargo.toml"

    for line_no, line in enumerate(text.splitlines(), start=1):
        for name, regex in COMPILED_FORBIDDEN:
            if regex.search(line):
                findings.append(
                    {
                        "file": normalized_rel,
                        "line": line_no,
                        "rule": "FORBIDDEN",
                        "pattern": name,
                        "snippet": line.strip()[:160],
                    }
                )
        if (
            normalized_rel.startswith("app/")
            or normalized_rel.startswith("console/")
            or normalized_rel.startswith("companion/renderer/")
            or normalized_rel.startswith("extension/")
        ):
            for name, regex in COMPILED_CONSOLE_BANS:
                if regex.search(line):
                    findings.append(
                        {
                            "file": normalized_rel,
                            "line": line_no,
                            "rule": "CONSOLE_STATIC_BAN",
                            "pattern": name,
                            "snippet": line.strip()[:160],
                        }
                    )
        if not in_allowlist and not is_cargo_manifest:
            for name, regex in COMPILED_ALLOWLISTED:
                if regex.search(line):
                    findings.append(
                        {
                            "file": normalized_rel,
                            "line": line_no,
                            "rule": "ALLOWLIST_VIOLATION",
                            "pattern": name,
                            "snippet": line.strip()[:160],
                        }
                    )
    return findings


def scan_repo(root: pathlib.Path) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for dir_name in SCAN_DIRS:
        target_dir = root / dir_name
        if not target_dir.exists():
            continue
        for file_path in sorted(target_dir.rglob("*")):
            if not file_path.is_file():
                continue
            if any(part in EXCLUDED_PARTS for part in file_path.parts):
                continue
            if file_path.suffix.lower() not in SCAN_SUFFIXES:
                continue
            content = file_path.read_text(encoding="utf-8", errors="replace")
            rel = file_path.relative_to(root).as_posix()
            findings.extend(scan_text(content, rel))
    return findings


def main(argv: list[str] | None = None) -> int:
    root = pathlib.Path(argv[0]) if argv else pathlib.Path(__file__).resolve().parent.parent
    findings = scan_repo(root)
    if findings:
        print(f"CI GREP GATE FAILED: {len(findings)} violation(s) found:", file=sys.stderr)
        for item in findings:
            print(
                f"  {item['file']}:{item['line']} [{item['rule']}:{item['pattern']}] {item['snippet']}",
                file=sys.stderr,
            )
        return 1
    print(
        f"CI GREP GATE PASSED: 0 matches across {len(FORBIDDEN_PATTERNS)} forbidden patterns, "
        f"{len(CONSOLE_STATIC_BANS)} console static bans, "
        f"and {len(ALLOWLISTED_CAPTURE_APIS)} allow-listed capture APIs (allow-list: {sorted(CAPTURE_ALLOWLIST)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
