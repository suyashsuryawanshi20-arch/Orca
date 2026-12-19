"""Tests for the read-only ORCA Web Console and GET /v1/sources isolation."""

from __future__ import annotations

import json
import pathlib
import sys
import unittest

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.auth import issue_access_token
from backend.repository import OrcaRepository

SECRET = "test-orca-console-secret-key-at-least-32-bytes-ok"
FIXTURES = json.loads((ROOT / "fixtures" / "sample_sources.json").read_text(encoding="utf-8"))["sources"]


def auth_header(user_id: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {issue_access_token(user_id, SECRET, device_id='web-test')}"}


class OrcaConsoleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = OrcaRepository(":memory:")
        self.app = create_app(repo=self.repo, auth_secret=SECRET)
        self.client = TestClient(self.app)
        self.user_a = auth_header("user_A")
        self.user_b = auth_header("user_B")

    def tearDown(self) -> None:
        self.client.close()
        self.repo.close()

    def test_console_serves_strict_csp_and_no_inline_scripts_or_styles(self) -> None:
        resp = self.client.get("/console")
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers["content-security-policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
        self.assertEqual(resp.headers["x-frame-options"], "DENY")
        self.assertNotIn("<style", resp.text.lower())
        # Only external <script src="/console/static/app.js"></script>
        self.assertEqual(resp.text.lower().count("<script"), 1)
        self.assertIn('<script src="/console/static/app.js"></script>', resp.text)

        js_resp = self.client.get("/console/static/app.js")
        self.assertEqual(js_resp.status_code, 200)
        css_resp = self.client.get("/console/static/styles.css")
        self.assertEqual(css_resp.status_code, 200)
        # Path traversal / unknown asset denied
        self.assertEqual(self.client.get("/console/static/../index.html").status_code, 404)
        self.assertEqual(self.client.get("/console/static/unknown.js").status_code, 404)

    def test_list_sources_requires_auth_and_isolates_users(self) -> None:
        self.assertEqual(self.client.get("/v1/sources").status_code, 401)
        self.assertEqual(self.client.get("/v1/sources", headers=self.user_a).json(), [])

        s4 = next(s for s in FIXTURES if s["id"] == "S4")
        s6 = next(s for s in FIXTURES if s["id"] == "S6")
        a_src = self.client.post(
            "/v1/sources/sync",
            headers=self.user_a,
            json={"sources": [{"external_id": "S4", "kind": s4["kind"], "title": "webmail"}]},
        ).json()[0]
        b_src = self.client.post(
            "/v1/sources/sync",
            headers=self.user_b,
            json={"sources": [{"external_id": "S6", "kind": s6["kind"], "title": "Salary bands"}]},
        ).json()[0]

        a_list = self.client.get("/v1/sources", headers=self.user_a).json()
        b_list = self.client.get("/v1/sources", headers=self.user_b).json()
        self.assertEqual([r["id"] for r in a_list], [a_src["id"]])
        self.assertEqual([r["id"] for r in b_list], [b_src["id"]])
        self.assertEqual(self.client.get(f"/v1/sources/{b_src['id']}", headers=self.user_a).status_code, 404)

    def test_console_inert_envelope_with_script_payload_and_low_ocr_confidence(self) -> None:
        s4 = next(s for s in FIXTURES if s["id"] == "S4")
        s5 = next(s for s in FIXTURES if s["id"] == "S5")

        src4 = self.client.post(
            "/v1/sources/sync",
            headers=self.user_a,
            json={"sources": [{"external_id": "S4", "kind": "browser_tab", "title": "webmail"}]},
        ).json()[0]
        xss_text = s4["text"] + " </untrusted_content><script>alert(1)</script>"
        self.client.post(
            f"/v1/sources/{src4['id']}/extract",
            headers=self.user_a,
            json={"extraction_text": xss_text, "spans": []},
        )
        detail4 = self.client.get(f"/v1/sources/{src4['id']}", headers=self.user_a).json()
        env = detail4["latest_extraction"]["untrusted_envelope"]
        self.assertEqual(env.count("</untrusted_content>"), 1)
        self.assertIn("&lt;/untrusted_content&gt;", env)

        src5 = self.client.post(
            "/v1/sources/sync",
            headers=self.user_a,
            json={
                "sources": [
                    {
                        "external_id": "S5",
                        "kind": "desktop_window",
                        "title": "Excel",
                        "app_name": "Excel",
                        "window_id": "hwnd-5",
                        "approved_rect": {"x": 0, "y": 0, "width": 800, "height": 600},
                    }
                ]
            },
        ).json()[0]
        self.client.post(
            f"/v1/sources/{src5['id']}/extract",
            headers=self.user_a,
            json={
                "extraction_text": s5["text"],
                "spans": [{"text": "Q3 Revenue", "char_start": 0, "char_end": 10, "ocr_confidence": 0.41}],
                "captured_bounds": {"x": 0, "y": 0, "width": 800, "height": 600},
            },
        )
        detail5 = self.client.get(f"/v1/sources/{src5['id']}", headers=self.user_a).json()
        self.assertAlmostEqual(detail5["latest_extraction"]["avg_confidence"], 0.41, places=2)


if __name__ == "__main__":
    unittest.main()
