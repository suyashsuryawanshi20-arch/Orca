"""Phase 4 tests: LLM citation verifier, OIDC PKCE, Postgres RLS session manager, health probes, Dockerfile."""

from __future__ import annotations

import base64
import hashlib
import pathlib
import sys
import unittest
from typing import Any

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.llm_adapter import answer_with_optional_llm, build_grounded_prompt, verify_llm_citations
from backend.oidc import OidcValidationError, build_authorize_url, generate_pkce_pair, validate_oidc_claims
from backend.pg_repository import PostgresRlsSessionManager
from backend.repository import OrcaRepository

SECRET = "test-orca-phase-4-secret-key-at-least-32-bytes-ok"


class Phase4ProductionTests(unittest.TestCase):
    def test_llm_citation_verifier_and_fail_closed_fallback(self) -> None:
        corpus = [
            {
                "source": {
                    "id": "src-1",
                    "external_id": "S1",
                    "title": "Project Atlas",
                    "kind": "browser_tab",
                    "app_name": "Chrome",
                },
                "extraction_text": "Project Atlas status. Launch date moved from March 4 to April 15.",
                "captured_at": "2026-12-10T09:00:00Z",
                "spans": [],
            }
        ]
        by_id = {"src-1": corpus[0]}
        txt = corpus[0]["extraction_text"]
        s = txt.index("April 15")
        good = [{"source_id": "src-1", "char_start": s, "char_end": s + len("April 15"), "quote": "April 15"}]
        bad = [{"source_id": "src-1", "char_start": s, "char_end": s + len("April 15"), "quote": "May 99!!"}]
        verified, rejected = verify_llm_citations(good + bad, by_id)
        self.assertEqual(len(verified), 1)
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0]["reason"], "QUOTE_MISMATCH")

        msgs = build_grounded_prompt("When is Atlas launching?", [{"source_id": "src-1", "kind": "browser_tab", "quote": "April 15"}])
        self.assertIn("<untrusted_content", msgs[1]["content"])

        # Hallucinating LLM -> fails closed to deterministic extractive answer
        res = answer_with_optional_llm(
            "When is Project Atlas launching?",
            corpus,
            llm_callable=lambda _m: {"answer": "Hallucinated!", "citations": bad},
        )
        self.assertIn("April 15", res["answer"])
        self.assertTrue(any("discarded" in w for w in res["warnings"]))

    def test_oidc_pkce_s256_and_claim_validation(self) -> None:
        verifier, challenge = generate_pkce_pair()
        expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        self.assertEqual(challenge, expected)
        url = build_authorize_url(
            authorization_endpoint="https://idp.example.com/authorize",
            client_id="orca-web",
            redirect_uri="https://orca.example.com/callback",
            state="st1",
            code_challenge=challenge,
            nonce="n1",
        )
        self.assertIn("code_challenge_method=S256", url)

        good_claims = {
            "iss": "https://idp.example.com",
            "aud": "orca-web",
            "exp": 2000,
            "nonce": "n1",
            "email_verified": True,
            "sub": "idp-user-42",
            "email": "Alice@Example.com",
        }
        out = validate_oidc_claims(
            good_claims,
            expected_issuer="https://idp.example.com",
            expected_audience="orca-web",
            expected_nonce="n1",
            now=1000,
        )
        self.assertEqual(out, {"sub": "idp-user-42", "email": "alice@example.com"})

        for bad_patch in (
            {"iss": "https://evil.example.com"},
            {"aud": "other-app"},
            {"exp": 999},
            {"nonce": "wrong"},
            {"email_verified": False},
        ):
            with self.assertRaises(OidcValidationError):
                validate_oidc_claims(
                    {**good_claims, **bad_patch},
                    expected_issuer="https://idp.example.com",
                    expected_audience="orca-web",
                    expected_nonce="n1",
                    now=1000,
                )

    def test_postgres_rls_session_manager(self) -> None:
        executed: list[tuple[str, Any]] = []

        class FakeCursor:
            def __init__(self, role_row: tuple[Any, ...]) -> None:
                self._role_row = role_row

            def __enter__(self) -> "FakeCursor":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def execute(self, sql: str, params: Any = None) -> None:
                executed.append((sql.strip(), params))

            def fetchone(self) -> tuple[Any, ...]:
                return self._role_row

        class FakeConn:
            def __init__(self, role_row: tuple[Any, ...]) -> None:
                self._role_row = role_row
                self.committed = False

            def cursor(self) -> FakeCursor:
                return FakeCursor(self._role_row)

            def commit(self) -> None:
                self.committed = True

            def rollback(self) -> None:
                return None

            def close(self) -> None:
                return None

        mgr = PostgresRlsSessionManager(lambda: FakeConn(("orca_api", False, False, False)))
        self.assertEqual(mgr.verify_startup_role(), "orca_api")
        with mgr.tenant_cursor("user_A"):
            pass
        self.assertTrue(any("set_config('app.current_user_id', %s, true)" in sql and params == ("user_A",) for sql, params in executed))

        with self.assertRaises(ValueError):
            with mgr.tenant_cursor("   "):
                pass

        bad_mgr = PostgresRlsSessionManager(lambda: FakeConn(("orca_admin", True, False, False)))
        with self.assertRaises(RuntimeError):
            bad_mgr.verify_startup_role()

    def test_healthz_readyz_and_dockerfile_hardening(self) -> None:
        repo = OrcaRepository(":memory:")
        app = create_app(repo=repo, auth_secret=SECRET, local_login_enabled=False)
        with TestClient(app) as c:
            h = c.get("/healthz")
            self.assertEqual(h.status_code, 200)
            self.assertEqual(h.json(), {"status": "ok"})
            r = c.get("/readyz")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json(), {"status": "ready", "mode": "read_only"})
        repo.close()

        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("ORCA_ENABLE_LOCAL_LOGIN=0", dockerfile)
        self.assertIn("USER orca", dockerfile)
        self.assertIn("--factory", dockerfile)


if __name__ == "__main__":
    unittest.main()
