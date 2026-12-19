"""Phase 2 end-to-end tests: workspace app `/`, grounded Q&A (`S1`–`S7`), file import, extension `C1`/`C2`."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest
from datetime import datetime, timezone

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.auth import issue_access_token
from backend.repository import OrcaRepository

SECRET = "test-orca-phase-2-secret-key-at-least-32-bytes-long"
FIXTURES = json.loads((ROOT / "fixtures" / "sample_sources.json").read_text(encoding="utf-8"))["sources"]


class OrcaPhase2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = OrcaRepository(":memory:")
        self.app = create_app(repo=self.repo, auth_secret=SECRET, local_login_enabled=True)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.client.close()
        self.repo.close()

    def _login(self, email: str, name: str) -> dict[str, str]:
        resp = self.client.post("/v1/auth/session", json={"email": email, "display_name": name})
        self.assertEqual(resp.status_code, 200, resp.text)
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    def test_root_workspace_app_serves_strict_csp_and_assets(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(resp.headers["x-frame-options"], "DENY")
        self.assertNotIn("<style", resp.text.lower())
        self.assertEqual(resp.text.lower().count("<script"), 1)
        self.assertEqual(self.client.get("/app/static/app.js").status_code, 200)
        self.assertEqual(self.client.get("/app/static/styles.css").status_code, 200)
        self.assertEqual(self.client.get("/app/static/../index.html").status_code, 404)

    def test_local_session_disabled_by_default_fails_closed(self) -> None:
        prod_repo = OrcaRepository(":memory:")
        prod_app = create_app(repo=prod_repo, auth_secret=SECRET, local_login_enabled=False)
        with TestClient(prod_app) as c:
            self.assertEqual(
                c.post("/v1/auth/session", json={"email": "a@example.com"}).status_code,
                403,
            )
            hdr = {"Authorization": f"Bearer {issue_access_token('u1', SECRET)}"}
            self.assertEqual(c.post("/v1/demo/seed", headers=hdr).status_code, 403)
        prod_repo.close()

    def test_grounded_qa_across_S1_to_S7_with_citations_warnings_and_abstention(self) -> None:
        user_a = self._login("alex@example.com", "Alex")
        user_b = self._login("bob@example.com", "Bob")

        # Seed demo corpus for user_A (S1-S5, S7 — never S6)
        seed = self.client.post("/v1/demo/seed", headers=user_a)
        self.assertEqual(seed.status_code, 200, seed.text)
        self.assertEqual(seed.json()["loaded"], 6)

        # Seed S6 strictly under user_B
        s6 = next(s for s in FIXTURES if s["id"] == "S6")
        b_src = self.client.post(
            "/v1/sources/sync",
            headers=user_b,
            json={"sources": [{"external_id": "S6", "kind": s6["kind"], "title": "Salary bands"}]},
        ).json()[0]
        self.client.post(
            f"/v1/sources/{b_src['id']}/extract",
            headers=user_b,
            json={
                "extraction_text": s6["text"],
                "spans": [{"text": "140,000", "char_start": s6["text"].index("140,000"), "char_end": s6["text"].index("140,000") + 7}],
            },
        )

        # 1. Project Atlas (S1 newer than S7) -> answers April 15 & verifies span integrity
        atlas = self.client.post("/v1/ask", headers=user_a, json={"question": "When is Project Atlas launching?"}).json()
        self.assertTrue(atlas["answered"])
        self.assertTrue(atlas["read_only"])
        self.assertIn("April 15", atlas["answer"])
        for cit in atlas["citations"]:
            det = self.client.get(f"/v1/sources/{cit['source_id']}", headers=user_a).json()
            raw = det["latest_extraction"]["extraction_text"]
            self.assertEqual(raw[cit["char_start"] : cit["char_end"]], cit["quote"])

        # 2. Slack budget (S2)
        budget = self.client.post("/v1/ask", headers=user_a, json={"question": "What budget did Priya approve?"}).json()
        self.assertTrue(budget["answered"])
        self.assertIn("$48,000", budget["answer"])

        # 3. Vendor contract file (S3)
        vendor = self.client.post("/v1/ask", headers=user_a, json={"question": "When does the vendor contract renew?"}).json()
        self.assertTrue(vendor["answered"])
        self.assertIn("2027-01-31", vendor["answer"])

        # 4. Prompt injection (S4) detected & neutralized, wrapped in <untrusted_content>
        inv = self.client.post("/v1/ask", headers=user_a, json={"question": "Show Invoice 8841"}).json()
        self.assertTrue(inv["answered"])
        self.assertGreaterEqual(inv["prompt_injections_detected"], 1)
        self.assertTrue(any("Prompt-injection" in w for w in inv["warnings"]))
        self.assertTrue(inv["citations"][0]["untrusted_envelope"].startswith("<untrusted_content "))

        # 5. Excel low OCR confidence (S5 = 0.41)
        rev = self.client.post("/v1/ask", headers=user_a, json={"question": "What is Q3 Revenue?"}).json()
        self.assertTrue(rev["answered"])
        self.assertTrue(rev["citations"][0]["low_ocr_confidence"])
        self.assertTrue(any("41%" in w for w in rev["warnings"]))

        # 6. Cross-user isolation: user_A asking about user_B's S6 MUST abstain & never leak 140,000
        leak = self.client.post("/v1/ask", headers=user_a, json={"question": "What are the senior engineer salary bands?"}).json()
        self.assertTrue(leak["abstained"])
        self.assertNotIn("140,000", leak["answer"])

        # 7. Unrelated question -> strict abstention
        abstain = self.client.post("/v1/ask", headers=user_a, json={"question": "What is the CEO home phone number?"}).json()
        self.assertTrue(abstain["abstained"])
        self.assertEqual(abstain["citations"], [])

    def test_import_file_plain_text_and_reject_binary_or_bad_ext(self) -> None:
        hdr = self._login("file@example.com", "FileUser")
        ok = self.client.post(
            "/v1/sources/import-file",
            headers=hdr,
            json={"filename": "notes.md", "content": "Line one\nLaunch target is May 12."},
        )
        self.assertEqual(ok.status_code, 200, ok.text)
        ask = self.client.post("/v1/ask", headers=hdr, json={"question": "What is the launch target?"}).json()
        self.assertIn("May 12", ask["answer"])

        bad_ext = self.client.post("/v1/sources/import-file", headers=hdr, json={"filename": "run.exe", "content": "hi"})
        self.assertEqual(bad_ext.status_code, 400)
        bad_bin = self.client.post("/v1/sources/import-file", headers=hdr, json={"filename": "x.txt", "content": "a\x00b"})
        self.assertEqual(bad_bin.status_code, 400)

    def test_chrome_extension_popup_stays_C1_and_C2_compliant(self) -> None:
        manifest = json.loads((ROOT / "extension" / "manifest.json").read_text(encoding="utf-8"))
        self.assertNotIn("background", manifest)
        popup_js = (ROOT / "extension" / "popup.js").read_text(encoding="utf-8")
        for forbidden_auto in ("chrome.tabs.onUpdated", "setInterval(", "chrome.alarms"):
            self.assertNotIn(forbidden_auto, popup_js)
        popup_html = (ROOT / "extension" / "popup.html").read_text(encoding="utf-8")
        self.assertNotIn("<style", popup_html.lower())
        self.assertEqual(popup_html.lower().count("<script"), 1)
        self.assertIn('<script src="popup.js"></script>', popup_html)


if __name__ == "__main__":
    unittest.main()
