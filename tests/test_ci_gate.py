"""T5 (CI grep gate + allow-list) and C1 (Chrome MV3 manifest permissions) tests."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import ci_grep_gate


class CiGateAndManifestTests(unittest.TestCase):
    def test_T5_repo_has_zero_violations(self) -> None:
        findings = ci_grep_gate.scan_repo(ROOT)
        self.assertEqual(findings, [], f"T5 CI gate violations: {findings}")

    def test_T5_gate_catches_every_forbidden_api_family(self) -> None:
        samples = [
            "img = " + "capture" + "Screen()",
            "opts = { " + "full" + "screen: true }",
            "CGDisplay" + "CreateImage(displayId)",
            "CGDisplay" + "StreamCreate(id, w, h)",
            "CGWindowList" + "CreateImage(rect, " + "kCGWindowList" + "OptionOnScreenOnly, 0, 0)",
            "SCShareable" + "Content.displays",
            "SCContent" + "Filter(display: mainDisplay, excludingWindows: [])",
            "Bit" + "Blt(hdcMem, 0, 0, w, h, hdcScreen, 0, 0, SRCCOPY)",
            "navigator.mediaDevices.get" + "DisplayMedia({ video: true })",
            "const dc = " + "desktop" + "Capturer;",
            "interop->CreateFor" + "Monitor(hMonitor)",
            "use " + "x" + "cap::Monitor;",
            "use " + "sc" + "rap::Capturer;",
            "use " + "screen" + "shots::Screen;",
            "let m = " + "Monitor" + "::all();",
            "Send" + "Input(1, &input, sizeof(INPUT))",
        ]
        for snippet in samples:
            hits = ci_grep_gate.scan_text(snippet, "companion/src-tauri/src/other.rs")
            self.assertTrue(hits, f"CI grep gate failed to catch: {snippet}")

    def test_T5_allowlist_blocks_capture_apis_outside_capture_window_rs(self) -> None:
        snippet = "use windows::" + "Graphics::Capture::GraphicsCaptureItem;"
        blocked = ci_grep_gate.scan_text(snippet, "companion/src-tauri/src/lib.rs")
        self.assertTrue(blocked)
        self.assertEqual(blocked[0]["rule"], "ALLOWLIST_VIOLATION")

        allowed = ci_grep_gate.scan_text(snippet, "companion/src-tauri/src/capture_window.rs")
        self.assertEqual(allowed, [])

    def test_T5_console_static_bans_catch_xss_and_dynamic_exec(self) -> None:
        bad_snippets = [
            "el." + "inner" + "HTML = data;",
            "el." + "outer" + "HTML = data;",
            "el." + "insertAdjacent" + "HTML('beforeend', data);",
            "document." + "write(data);",
            "ev" + "al(userInput);",
            "new " + "Function('return 1')();",
            "navigator.mediaDevices.get" + "DisplayMedia({ video: true });",
        ]
        for snippet in bad_snippets:
            hits = ci_grep_gate.scan_text(snippet, "console/static/app.js")
            self.assertTrue(hits, f"CI grep gate failed to catch console ban: {snippet}")

    def test_C1_chrome_manifest_permissions_strictly_minimal(self) -> None:
        manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["manifest_version"], 3)
        self.assertEqual(
            set(manifest["permissions"]),
            {"tabs", "activeTab", "scripting", "storage", "identity"},
        )
        for forbidden in ("host_permissions", "optional_host_permissions"):
            self.assertNotIn(forbidden, manifest)
        serialized = json.dumps(manifest)
        for banned_token in ("<all_urls>", "cookies", "webRequest", "history"):
            self.assertNotIn(banned_token, serialized)


if __name__ == "__main__":
    unittest.main()
