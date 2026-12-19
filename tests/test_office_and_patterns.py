"""Tests for real in-memory XLSX / DOCX / CSV parsing, attack rejection, and pattern/claims learning."""

from __future__ import annotations

import base64
import io
import pathlib
import sys
import unittest
import zipfile

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.office_parser import OfficeParseError, parse_office_bytes
from backend.repository import OrcaRepository

SECRET = "test-orca-office-secret-key-at-least-32-bytes-ok"


def build_synthetic_xlsx(*, q3_rev: str = "1,240,000", inject_xxe: bool = False, include_macro: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "xl/workbook.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
                      xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
              <sheets>
                <sheet name="Revenue" sheetId="1" r:id="rId1"/>
                <sheet name="Budgets" sheetId="2" r:id="rId2"/>
              </sheets>
            </workbook>""",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            """<?xml version="1.0" encoding="UTF-8"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="rId1" Type="worksheet" Target="worksheets/sheet1.xml"/>
              <Relationship Id="rId2" Type="worksheet" Target="worksheets/sheet2.xml"/>
            </Relationships>""",
        )
        doctype = '<!DOCTYPE sst [<!ENTITY xxe "boom">]>' if inject_xxe else ""
        zf.writestr(
            "xl/sharedStrings.xml",
            f"""<?xml version="1.0" encoding="UTF-8"?>{doctype}
            <sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <si><t>Q3 Revenue</t></si>
              <si><t>{q3_rev}</t></si>
              <si><t>Q4 Forecast</t></si>
              <si><t>Engineering Budget</t></si>
              <si><t>$48,000</t></si>
              <si><t>Renewal Date</t></si>
              <si><t>2027-01-31</t></si>
            </sst>""",
        )
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="s"><v>0</v></c>
                  <c r="B1" t="s"><v>1</v></c>
                </row>
                <row r="2">
                  <c r="A2" t="s"><v>2</v></c>
                  <c r="B2"><f>B1*1.2</f><v>1488000</v></c>
                </row>
              </sheetData>
            </worksheet>""",
        )
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
              <sheetData>
                <row r="1">
                  <c r="A1" t="s"><v>3</v></c>
                  <c r="B1" t="s"><v>4</v></c>
                </row>
                <row r="2">
                  <c r="A2" t="s"><v>5</v></c>
                  <c r="B2" t="s"><v>6</v></c>
                </row>
              </sheetData>
            </worksheet>""",
        )
        if include_macro:
            zf.writestr("xl/vbaProject.bin", b"FAKE_VBA")
    return buf.getvalue()


def build_synthetic_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "word/document.xml",
            """<?xml version="1.0" encoding="UTF-8"?>
            <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
              <w:body>
                <w:p><w:r><w:t>Project Atlas Launch Brief</w:t></w:r></w:p>
                <w:p><w:r><w:t>Contract notice period is 60 days prior to 2027-01-31.</w:t></w:r></w:p>
                <w:tbl>
                  <w:tr>
                    <w:tc><w:p><w:r><w:t>Milestone</w:t></w:r></w:p></w:tc>
                    <w:tc><w:p><w:r><w:t>April 15, 2027</w:t></w:r></w:p></w:tc>
                  </w:tr>
                </w:tbl>
              </w:body>
            </w:document>""",
        )
    return buf.getvalue()


class OfficeAndPatternsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = OrcaRepository(":memory:")
        self.app = create_app(repo=self.repo, auth_secret=SECRET, local_login_enabled=True)
        self.client = TestClient(self.app)
        tok_a = self.client.post("/v1/auth/session", json={"email": "alice@test.local", "display_name": "Alice"}).json()["access_token"]
        tok_b = self.client.post("/v1/auth/session", json={"email": "bob@test.local", "display_name": "Bob"}).json()["access_token"]
        self.user_a = {"Authorization": f"Bearer {tok_a}"}
        self.user_b = {"Authorization": f"Bearer {tok_b}"}

    def tearDown(self) -> None:
        self.client.close()
        self.repo.close()

    def test_real_xlsx_and_docx_import_ask_and_pattern_conflict_detection(self) -> None:
        xlsx_v1 = base64.b64encode(build_synthetic_xlsx(q3_rev="1,240,000")).decode("ascii")
        r1 = self.client.post(
            "/v1/sources/import-office",
            headers=self.user_a,
            json={"filename": "Q3_Financials_v1.xlsx", "content_base64": xlsx_v1},
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        body1 = r1.json()
        self.assertEqual(body1["ocr_engine"], "ooxml_xlsx_parser")
        self.assertIn("[Sheet: Revenue]", body1["extraction_text"])
        self.assertIn("Q3 Revenue | 1,240,000", body1["extraction_text"])
        self.assertIn("[Sheet: Budgets]", body1["extraction_text"])
        self.assertIn("Engineering Budget | $48,000", body1["extraction_text"])
        for sp in body1["spans"]:
            self.assertEqual(body1["extraction_text"][sp["char_start"] : sp["char_end"]], sp["text"])

        # Second Excel version with conflicting Q3 Revenue figure
        xlsx_v2 = base64.b64encode(build_synthetic_xlsx(q3_rev="1,310,000")).decode("ascii")
        self.assertEqual(
            self.client.post(
                "/v1/sources/import-office",
                headers=self.user_a,
                json={"filename": "Q3_Financials_v2.xlsx", "content_base64": xlsx_v2},
            ).status_code,
            200,
        )

        # Real DOCX brief
        docx_b64 = base64.b64encode(build_synthetic_docx()).decode("ascii")
        rdoc = self.client.post(
            "/v1/sources/import-office",
            headers=self.user_a,
            json={"filename": "Atlas_Brief.docx", "content_base64": docx_b64},
        )
        self.assertEqual(rdoc.status_code, 200, rdoc.text)
        self.assertIn("Milestone | April 15, 2027", rdoc.json()["extraction_text"])

        # Patterns & Claims API detects sheets, currency, dates, notice periods, AND Q3 Revenue conflict
        claims = self.client.get("/v1/claims", headers=self.user_a).json()
        self.assertTrue(claims["read_only"])
        self.assertGreaterEqual(len(claims["sheets_detected"]), 4)
        self.assertGreaterEqual(claims["counts"]["currency"], 2)
        self.assertGreaterEqual(claims["counts"]["date"], 2)
        self.assertGreaterEqual(claims["counts"]["notice_period"], 1)
        self.assertTrue(any(c["label"] == "q3 revenue" for c in claims["conflicts"]))

        # Ask directly against the imported Excel sheet
        ask = self.client.post("/v1/ask", headers=self.user_a, json={"question": "What is the Engineering Budget?"}).json()
        self.assertTrue(ask["answered"])
        self.assertIn("$48,000", ask["answer"])

        # Cross-user isolation: user_B sees zero claims from user_A's Office files
        b_claims = self.client.get("/v1/claims", headers=self.user_b).json()
        self.assertEqual(b_claims["sources_analyzed"], 0)
        self.assertEqual(b_claims["claims"], [])

    def test_security_rejects_macros_xxe_and_path_traversal(self) -> None:
        with self.assertRaises(OfficeParseError):
            parse_office_bytes("payroll.xlsm", build_synthetic_xlsx())
        with self.assertRaises(OfficeParseError):
            parse_office_bytes("macro.xlsx", build_synthetic_xlsx(include_macro=True))
        with self.assertRaises(OfficeParseError):
            parse_office_bytes("xxe.xlsx", build_synthetic_xlsx(inject_xxe=True))

        # Path traversal zip entry rejected
        trav_buf = io.BytesIO()
        with zipfile.ZipFile(trav_buf, "w") as zf:
            zf.writestr("../../evil.xml", "<a/>")
        with self.assertRaises(OfficeParseError):
            parse_office_bytes("evil.xlsx", trav_buf.getvalue())

        # API rejects bad base64 & macro extension with 400
        self.assertEqual(
            self.client.post(
                "/v1/sources/import-office",
                headers=self.user_a,
                json={"filename": "bad.xlsm", "content_base64": base64.b64encode(b"abc").decode("ascii")},
            ).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/v1/sources/import-office",
                headers=self.user_a,
                json={"filename": "ok.xlsx", "content_base64": "!!!not-base64!!!"},
            ).status_code,
            400,
        )


if __name__ == "__main__":
    unittest.main()
