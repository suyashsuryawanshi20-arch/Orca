"""Phase 5.1 unit tests: env DB selection, Postgres repository contract (MOCK), OIDC config & JWKS rotation."""

from __future__ import annotations

import os
import pathlib
import sys
import unittest
from datetime import datetime, timezone
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app import create_repository_from_env
from backend.oidc import JwksCache, OidcConfig, OidcValidationError
from backend.pg_repository import PostgresOrcaRepository
from backend.repository import OrcaRepository


class _MockPgCursor:
    def __init__(self, log: list[tuple[str, Any]], role_row: tuple[Any, ...], rows: list[tuple[Any, ...]]) -> None:
        self._log = log
        self._role_row = role_row
        self._rows = rows
        self.rowcount = len(rows)

    def __enter__(self) -> "_MockPgCursor":
        return self

    def __exit__(self, *_a: Any) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        self._last_sql = sql.strip()
        self._log.append((self._last_sql, params))

    def fetchone(self) -> tuple[Any, ...] | None:
        if "FROM pg_roles" in getattr(self, "_last_sql", ""):
            return self._role_row
        if self._rows:
            return self._rows[0]
        return None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _MockPgConn:
    def __init__(self, log: list[tuple[str, Any]], role_row: tuple[Any, ...] = ("orca_api", False, False, False), rows: list[tuple[Any, ...]] | None = None) -> None:
        self._log = log
        self._role_row = role_row
        self._rows = rows or []

    def cursor(self) -> _MockPgCursor:
        return _MockPgCursor(self._log, self._role_row, self._rows)

    def commit(self) -> None:
        self._log.append(("COMMIT", None))

    def rollback(self) -> None:
        self._log.append(("ROLLBACK", None))

    def close(self) -> None:
        self._log.append(("CLOSE", None))


class Phase51Tests(unittest.TestCase):
    def test_db_backend_env_selection_fails_closed(self) -> None:
        orig_backend = os.environ.get("ORCA_DB_BACKEND")
        orig_dsn = os.environ.get("ORCA_POSTGRES_DSN")
        try:
            os.environ["ORCA_DB_BACKEND"] = "sqlite"
            repo, owns = create_repository_from_env()
            self.assertIsInstance(repo, OrcaRepository)
            self.assertTrue(owns)
            repo.close()

            os.environ["ORCA_DB_BACKEND"] = "mysql"
            with self.assertRaises(RuntimeError):
                create_repository_from_env()

            os.environ["ORCA_DB_BACKEND"] = "postgres"
            os.environ.pop("ORCA_POSTGRES_DSN", None)
            with self.assertRaises(RuntimeError):
                create_repository_from_env()
        finally:
            if orig_backend is None:
                os.environ.pop("ORCA_DB_BACKEND", None)
            else:
                os.environ["ORCA_DB_BACKEND"] = orig_backend
            if orig_dsn is None:
                os.environ.pop("ORCA_POSTGRES_DSN", None)
            else:
                os.environ["ORCA_POSTGRES_DSN"] = orig_dsn

    def test_postgres_repo_contract_role_guard_and_context_scrub_MOCK(self) -> None:
        """MOCK unit test of SQL contract & tenant scrub — NOT a live Postgres proof."""
        log: list[tuple[str, Any]] = []
        pg_repo = PostgresOrcaRepository(lambda: _MockPgConn(log))
        self.assertEqual(pg_repo.verify_startup_role(), "orca_api")

        # Retention read/write sets and scrubs tenant context
        pol = pg_repo.set_retention_policy("user_A", 14, audit_retention_days=180, now=datetime(2026, 12, 19, tzinfo=timezone.utc))
        self.assertEqual(pol["retention_days"], 14)
        self.assertEqual(pol["audit_retention_days"], 180)
        set_calls = [p for sql, p in log if "set_config('app.current_user_id', %s, true)" in sql]
        scrub_calls = [sql for sql, _p in log if "set_config('app.current_user_id', '', true)" in sql]
        self.assertTrue(all(p == ("user_A",) for p in set_calls))
        self.assertGreaterEqual(len(scrub_calls), 2)

        # Reject non-UUID source_ref inside _insert_audit
        with self.assertRaises(ValueError):
            pg_repo._insert_audit(
                _MockPgCursor(log, ("orca_api", False, False, False), []),
                user_id="user_A",
                source_id=None,
                source_ref="Sensitive Window Title",
                event_type="source_synced",
                captured_bounds=None,
                metadata={},
                timestamp=datetime(2026, 12, 19, tzinfo=timezone.utc),
            )

        # Superuser role rejected on startup
        bad_repo = PostgresOrcaRepository(lambda: _MockPgConn([], role_row=("orca_admin", True, False, False)))
        with self.assertRaises(RuntimeError):
            bad_repo.verify_startup_role()

    def test_oidc_config_from_env_and_jwks_rotation_MOCK(self) -> None:
        valid_env = {
            "ORCA_OIDC_ISSUER": "https://idp.example.com/",
            "ORCA_OIDC_CLIENT_ID": "orca-staging",
            "ORCA_OIDC_AUTH_ENDPOINT": "https://idp.example.com/authorize",
            "ORCA_OIDC_TOKEN_ENDPOINT": "https://idp.example.com/token",
            "ORCA_OIDC_JWKS_URI": "https://idp.example.com/.well-known/jwks.json",
            "ORCA_OIDC_REDIRECT_URIS": "https://staging.orca.example.com/v1/auth/oidc/callback",
        }
        cfg = OidcConfig.from_env(valid_env)
        self.assertEqual(cfg.issuer, "https://idp.example.com")
        self.assertIn("https://staging.orca.example.com/v1/auth/oidc/callback", cfg.allowed_redirect_uris)

        with self.assertRaises(OidcValidationError):
            OidcConfig.from_env({**valid_env, "ORCA_OIDC_JWKS_URI": "http://insecure.example.com/jwks"})
        with self.assertRaises(OidcValidationError):
            OidcConfig.from_env({**valid_env, "ORCA_OIDC_CLIENT_ID": ""})

        # JWKS cache refreshes once on unknown `kid` (key rotation)
        responses = [
            {"keys": [{"kid": "k1", "kty": "RSA"}]},
            {"keys": [{"kid": "k1", "kty": "RSA"}, {"kid": "k2", "kty": "RSA"}]},
        ]
        calls = {"n": 0}

        def fake_fetch() -> dict[str, Any]:
            idx = min(calls["n"], len(responses) - 1)
            calls["n"] += 1
            return responses[idx]

        cache = JwksCache(fake_fetch, ttl_seconds=3600)
        self.assertEqual(cache.get_key("k1", now=100)["kid"], "k1")
        self.assertEqual(cache.get_key("k1", now=200)["kid"], "k1")
        self.assertEqual(calls["n"], 1)  # served from cache
        self.assertEqual(cache.get_key("k2", now=201)["kid"], "k2")
        self.assertEqual(calls["n"], 2)  # forced refresh on rotation
        with self.assertRaises(OidcValidationError):
            cache.get_key("unknown-kid", now=202)


if __name__ == "__main__":
    unittest.main()
