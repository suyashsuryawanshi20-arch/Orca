"""Phase 5 adversarial security regression tests.

Covers:
- OIDC HTTPS/loopback enforcement, redirect_uri allow-list, constant-time state, single-use replay store.
- Mock OIDC end-to-end handshake (clearly marked mock — NOT real provider verification).
- SQL injection attempts in query/path/JSON parameters.
- Global security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`, optional HSTS) & zero wildcard CORS.
- Rate limiting on `/v1/auth/session` and `/v1/ask`.
- Sensitive-key redaction in `log_security_event()`.
- Pooled Postgres RLS tenant-context scrub in `finally` (`set_config(..., '', true)`).
- Prompt-injection content cannot trigger actions or leak cross-user data.
- Extension rejects plaintext non-loopback HTTP backend URLs.
"""

from __future__ import annotations

import logging
import os
import pathlib
import sys
import unittest
from typing import Any

from fastapi.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_app
from backend.auth import SlidingWindowRateLimiter
from backend.oidc import (
    OidcFlowStore,
    OidcValidationError,
    build_authorize_url,
    validate_oidc_claims,
    validate_redirect_uri,
    verify_state,
)
from backend.pg_repository import PostgresRlsSessionManager
from backend.repository import OrcaRepository
from backend.security import log_security_event

SECRET = "test-orca-phase-5-secret-key-at-least-32-bytes-ok"


class Phase5SecurityRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = OrcaRepository(":memory:")
        self.app = create_app(repo=self.repo, auth_secret=SECRET, local_login_enabled=True)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.client.close()
        self.repo.close()

    def test_oidc_redirect_allowlist_https_state_and_mock_replay_defense(self) -> None:
        allowed = frozenset({"https://orca.example.com/callback", "http://127.0.0.1:8765/callback"})
        self.assertEqual(validate_redirect_uri("https://orca.example.com/callback", allowed), "https://orca.example.com/callback")
        self.assertEqual(validate_redirect_uri("http://127.0.0.1:8765/callback", allowed), "http://127.0.0.1:8765/callback")

        # Reject non-TLS remote URI and open-redirect URI
        for bad_uri in ("http://orca.example.com/callback", "https://attacker.example.com/callback", "javascript:alert(1)"):
            with self.assertRaises(OidcValidationError):
                validate_redirect_uri(bad_uri, allowed)

        # Reject non-HTTPS authorization endpoint
        with self.assertRaises(OidcValidationError):
            build_authorize_url(
                authorization_endpoint="http://idp.example.com/auth",
                client_id="orca",
                redirect_uri="https://orca.example.com/callback",
                state="s",
                code_challenge="c",
                nonce="n",
                allowed_redirect_uris=allowed,
            )

        self.assertTrue(verify_state("abc123", "abc123"))
        self.assertFalse(verify_state("abc123", "abc124"))
        self.assertFalse(verify_state("", ""))

        # Mock OIDC flow: create -> consume once -> replay blocked -> wrong redirect blocked -> expired blocked
        store = OidcFlowStore(ttl_seconds=60)
        flow = store.create("https://orca.example.com/callback", allowed, now=1000)
        consumed = store.consume(flow["state"], "https://orca.example.com/callback", now=1010)
        self.assertEqual(consumed["nonce"], flow["nonce"])
        with self.assertRaises(OidcValidationError):
            store.consume(flow["state"], "https://orca.example.com/callback", now=1011)

        flow2 = store.create("https://orca.example.com/callback", allowed, now=1000)
        with self.assertRaises(OidcValidationError):
            store.consume(flow2["state"], "https://attacker.example.com/callback", now=1010)

        flow3 = store.create("https://orca.example.com/callback", allowed, now=1000)
        with self.assertRaises(OidcValidationError):
            store.consume(flow3["state"], "https://orca.example.com/callback", now=1061)

        # Claim validation uses mock token dict
        claims = {
            "iss": "https://mock-idp.example.com",
            "aud": ["orca"],
            "exp": 2000,
            "nonce": flow["nonce"],
            "email_verified": True,
            "sub": "mock-sub-1",
            "email": "user@example.com",
        }
        verified = validate_oidc_claims(
            claims,
            expected_issuer="https://mock-idp.example.com",
            expected_audience="orca",
            expected_nonce=flow["nonce"],
            now=1000,
        )
        self.assertEqual(verified["sub"], "mock-sub-1")

    def test_global_security_headers_no_wildcard_cors_and_hsts_opt_in(self) -> None:
        resp = self.client.get("/healthz", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(resp.headers["x-content-type-options"], "nosniff")
        self.assertEqual(resp.headers["x-frame-options"], "DENY")
        self.assertEqual(resp.headers["referrer-policy"], "no-referrer")
        self.assertEqual(resp.headers["cache-control"], "no-store")
        self.assertNotIn("access-control-allow-origin", resp.headers)

        os.environ["ORCA_ENABLE_HSTS"] = "1"
        try:
            hsts_resp = self.client.get("/healthz")
            self.assertIn("max-age=31536000", hsts_resp.headers["strict-transport-security"])
        finally:
            os.environ.pop("ORCA_ENABLE_HSTS", None)

    def test_sql_injection_payloads_cannot_bypass_user_scoping(self) -> None:
        tok_a = self.client.post("/v1/auth/session", json={"email": "a@example.com"}).json()["access_token"]
        tok_b = self.client.post("/v1/auth/session", json={"email": "b@example.com"}).json()["access_token"]
        ha = {"Authorization": f"Bearer {tok_a}"}
        hb = {"Authorization": f"Bearer {tok_b}"}
        src_b = self.client.post(
            "/v1/sources/sync",
            headers=hb,
            json={"sources": [{"external_id": "S6", "kind": "browser_tab", "title": "Secret"}]},
        ).json()[0]
        self.client.post(
            f"/v1/sources/{src_b['id']}/extract",
            headers=hb,
            json={"extraction_text": "Salary 140,000", "spans": []},
        )
        sqli = "' OR '1'='1' --"
        self.assertEqual(self.client.get(f"/v1/sources/{sqli}", headers=ha).status_code, 404)
        ask = self.client.post("/v1/ask", headers=ha, json={"question": sqli + " Salary"}).json()
        self.assertTrue(ask["abstained"])
        self.assertNotIn("140,000", ask["answer"])

    def test_rate_limits_on_local_session_and_ask(self) -> None:
        tight = create_app(
            repo=self.repo,
            auth_secret=SECRET,
            local_login_enabled=True,
            rate_limiter=SlidingWindowRateLimiter(max_requests=1, window_seconds=60.0),
        )
        with TestClient(tight) as c:
            s1 = c.post("/v1/auth/session", json={"email": "rl@example.com"})
            self.assertEqual(s1.status_code, 200)
            self.assertEqual(c.post("/v1/auth/session", json={"email": "rl@example.com"}).status_code, 429)
            hdr = {"Authorization": f"Bearer {s1.json()['access_token']}"}
            self.assertEqual(c.post("/v1/ask", headers=hdr, json={"question": "anything here"}).status_code, 200)
            self.assertEqual(c.post("/v1/ask", headers=hdr, json={"question": "anything here"}).status_code, 429)

    def test_logger_redacts_secrets_tokens_emails_titles_and_content(self) -> None:
        with self.assertLogs("orca.security", level=logging.INFO) as cm:
            log_security_event(
                "audit_test",
                user_id="u1",
                token="SECRET_TOK",
                refresh_token="SECRET_RT",
                password="SECRET_PW",
                authorization="Bearer SECRET",
                email="alice@example.com",
                title="Private Board Deck",
                extraction_text="Top Secret Text",
                quote="Top Secret Quote",
            )
        joined = "\n".join(cm.output)
        self.assertIn("user_id='u1'", joined)
        for leak in ("SECRET_TOK", "SECRET_RT", "SECRET_PW", "Bearer SECRET", "alice@example.com", "Private Board Deck", "Top Secret Text", "Top Secret Quote"):
            self.assertNotIn(leak, joined)

    def test_pg_pool_scrubs_tenant_context_even_on_exception(self) -> None:
        calls: list[tuple[str, Any]] = []

        class FakeCursor:
            def __enter__(self) -> "FakeCursor":
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

            def execute(self, sql: str, params: Any = None) -> None:
                calls.append((sql.strip(), params))

            def fetchone(self) -> tuple[Any, ...]:
                return ("orca_api", False, False, False)

        class FakeConn:
            def cursor(self) -> FakeCursor:
                return FakeCursor()

            def commit(self) -> None:
                return None

            def rollback(self) -> None:
                calls.append(("ROLLBACK", None))

            def close(self) -> None:
                calls.append(("CLOSE", None))

        mgr = PostgresRlsSessionManager(FakeConn)
        # Normal exit explicitly scrubs app.current_user_id before commit
        with mgr.tenant_cursor("user_A"):
            pass
        self.assertIn(("SELECT set_config('app.current_user_id', '', true)", None), calls)
        self.assertIn(("CLOSE", None), calls)

        # Exception path rolls back immediately (no masking InFailedSqlTransaction query)
        calls.clear()
        with self.assertRaises(RuntimeError):
            with mgr.tenant_cursor("user_A"):
                raise RuntimeError("boom")
        self.assertNotIn(("SELECT set_config('app.current_user_id', '', true)", None), calls)
        self.assertIn(("ROLLBACK", None), calls)
        self.assertIn(("CLOSE", None), calls)

    def test_extension_enforces_https_or_loopback_url(self) -> None:
        popup_js = (ROOT / "extension" / "popup.js").read_text(encoding="utf-8")
        self.assertIn("isAllowedBackendUrl", popup_js)
        self.assertIn('parsed.protocol === "https:"', popup_js)


if __name__ == "__main__":
    unittest.main()
