"""PostgreSQL RLS & retention integration tests (Phase 1.5b Gate 2).

Runs in CI with Docker Postgres 16 (`.github/workflows/phase15b-ci.yml`).
- When `ORCA_REQUIRE_POSTGRES=1` (CI), missing `psycopg` or `ORCA_POSTGRES_DSN`
  FAILS loudly instead of skipping.
- Switches to non-owner, non-superuser, NOBYPASSRLS role `orca_app` and asserts
  `current_user == 'orca_app'`, `rolsuper == false`, `rolbypassrls == false`
  immediately before every isolation check.
- Tests BOTH never-set (`NULL`) on a fresh connection AND post-reset (`''`) after
  a transaction that previously used `set_config`.
- Gets retention user IDs via narrow SECURITY DEFINER `list_retention_user_ids()`
  and runs each user's purge in its OWN transaction (no BYPASSRLS).
"""

from __future__ import annotations

import os
import pathlib
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.models import ExtractRequest, SourceSyncItem
from backend.pg_repository import PostgresOrcaRepository
from backend.repository import InvalidRefreshTokenError
from backend.security import assert_postgres_rls_role

try:
    import psycopg
except ImportError:
    psycopg = None  # type: ignore[assignment]

DSN = os.environ.get("ORCA_POSTGRES_DSN")
REQUIRE_POSTGRES = os.environ.get("ORCA_REQUIRE_POSTGRES") == "1"


def _maybe_skip_decorator(cls: type) -> type:
    if REQUIRE_POSTGRES:
        return cls
    return unittest.skipUnless(
        psycopg is not None and bool(DSN),
        "Requires live Postgres via ORCA_POSTGRES_DSN and psycopg",
    )(cls)


@_maybe_skip_decorator
class PostgresRlsTests(unittest.TestCase):
    def setUp(self) -> None:
        if psycopg is None or not DSN:
            self.fail("ORCA_REQUIRE_POSTGRES=1 but psycopg or ORCA_POSTGRES_DSN is missing")
        self.conn = psycopg.connect(DSN, autocommit=False)
        self.user_a = f"user_a_{uuid.uuid4()}"
        self.user_b = f"user_b_{uuid.uuid4()}"

    def tearDown(self) -> None:
        self.conn.rollback()
        self.conn.close()

    def _enter_and_assert_app_role(self, cur: object) -> None:
        cur.execute("SET LOCAL ROLE orca_app")
        cur.execute("SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
        role_name, rolsuper, rolbypassrls = cur.fetchone()
        self.assertEqual(role_name, "orca_app", "Must be running as orca_app inside transaction")
        self.assertFalse(rolsuper, "App role must NOT be superuser")
        self.assertFalse(rolbypassrls, "App role must NOT have BYPASSRLS")

    def test_startup_role_guard_passes_under_orca_app(self) -> None:
        with self.conn.cursor() as cur:
            self._enter_and_assert_app_role(cur)
        self.assertEqual(assert_postgres_rls_role(self.conn), "orca_app")

    def test_rls_isolates_user_b_from_user_a_including_negative_cases(self) -> None:
        with self.conn.cursor() as cur:
            # Negative case 0: fresh connection where app.current_user_id was NEVER set (NULL).
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT current_setting('app.current_user_id', true)")
            self.assertIsNone(cur.fetchone()[0], "Fresh session setting should be NULL")
            cur.execute("SELECT id FROM sources")
            self.assertEqual(cur.fetchall(), [], "Never-set (NULL) tenant must yield 0 rows")

            # Seed user_A row, then end transaction so session resets setting to '' (empty string).
            cur.execute("SELECT set_config('app.current_user_id', %s, true)", (self.user_a,))
            source_id = str(uuid.uuid4())
            cur.execute(
                """
                INSERT INTO sources (id, user_id, external_id, kind, title)
                VALUES (%s, %s, 'S6', 'browser_tab', 'Salary bands')
                """,
                (source_id, self.user_a),
            )
        self.conn.commit()

        # Negative case 1: reused session where app.current_user_id reset to '' (not NULL).
        with self.conn.cursor() as cur:
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT current_setting('app.current_user_id', true)")
            self.assertEqual(cur.fetchone()[0], "", "Post-transaction setting resets to empty string")
            cur.execute("SELECT id FROM sources")
            self.assertEqual(cur.fetchall(), [], "Post-reset ('') tenant must yield 0 rows")

            # Switch to user_B and re-assert role immediately before each check
            cur.execute("SELECT set_config('app.current_user_id', %s, true)", (self.user_b,))
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT id FROM sources WHERE id = %s", (source_id,))
            self.assertEqual(cur.fetchall(), [], "RLS must hide user_A source from user_B")
            cur.execute("SELECT id FROM sources")
            self.assertEqual(cur.fetchall(), [], "RLS must isolate list query (GET /v1/sources)")

            # Negative case 2: cross-user UPDATE affects 0 rows
            self._enter_and_assert_app_role(cur)
            cur.execute("UPDATE sources SET title = 'tampered' WHERE id = %s", (source_id,))
            self.assertEqual(cur.rowcount, 0, "Cross-user UPDATE must affect 0 rows")

            # Negative case 3: cross-user DELETE affects 0 rows
            self._enter_and_assert_app_role(cur)
            cur.execute("DELETE FROM sources WHERE id = %s", (source_id,))
            self.assertEqual(cur.rowcount, 0, "Cross-user DELETE must affect 0 rows")

            # Negative case 4: cross-user INSERT rejected by WITH CHECK
            self._enter_and_assert_app_role(cur)
            cur.execute("SAVEPOINT sp_with_check")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cur.execute(
                    """
                    INSERT INTO sources (id, user_id, external_id, kind, title)
                    VALUES (%s, %s, 'SPOOF', 'browser_tab', 'Spoofed')
                    """,
                    (str(uuid.uuid4()), self.user_a),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_with_check")

            # Negative case 5: empty or whitespace user_id rejected by CHECK (btrim(user_id) <> '')
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT set_config('app.current_user_id', '', true)")
            cur.execute("SAVEPOINT sp_empty_uid")
            with self.assertRaises((psycopg.errors.CheckViolation, psycopg.errors.InsufficientPrivilege)):
                cur.execute(
                    """
                    INSERT INTO sources (id, user_id, external_id, kind, title)
                    VALUES (%s, '', 'EMPTY', 'browser_tab', 'Empty')
                    """,
                    (str(uuid.uuid4()),),
                )
            cur.execute("ROLLBACK TO SAVEPOINT sp_empty_uid")

            # Cleanup committed test row under user_A
            cur.execute("SELECT set_config('app.current_user_id', %s, true)", (self.user_a,))
            cur.execute("SELECT purge_account(%s)", (self.user_a,))
        self.conn.commit()

    def test_per_user_retention_loop_purges_both_users_without_bypassrls(self) -> None:
        now = datetime.now(timezone.utc)
        old = now - timedelta(days=48)
        very_old = now - timedelta(days=400)

        # Seed expired extraction & old audit for BOTH user_A and user_B (committed separately)
        for uid, ext_id in ((self.user_a, "S7A"), (self.user_b, "S7B")):
            with self.conn.cursor() as cur:
                self._enter_and_assert_app_role(cur)
                cur.execute("SELECT set_config('app.current_user_id', %s, true)", (uid,))
                sid = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO sources (id, user_id, external_id, kind, title) VALUES (%s, %s, %s, 'browser_tab', 'Old')",
                    (sid, uid, ext_id),
                )
                cur.execute(
                    """
                    INSERT INTO extractions (user_id, source_id, extraction_text, captured_at, expires_at)
                    VALUES (%s, %s, 'expired draft', %s, %s)
                    """,
                    (uid, sid, old, old + timedelta(days=30)),
                )
                cur.execute(
                    """
                    INSERT INTO audit_events (user_id, source_id, source_ref, event_type, timestamp)
                    VALUES (%s, %s, %s, 'source_synced', %s)
                    """,
                    (uid, sid, sid, very_old),
                )
            self.conn.commit()

        # Fetch user list from narrow SECURITY DEFINER helper (no BYPASSRLS, no content)
        with self.conn.cursor() as cur:
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT user_id FROM list_retention_user_ids()")
            user_ids = [r[0] for r in cur.fetchall()]
        self.conn.rollback()
        self.assertIn(self.user_a, user_ids)
        self.assertIn(self.user_b, user_ids)

        # Run each user's purge in its OWN transaction (set_config is transaction-scoped)
        total_ext = 0
        total_audit = 0
        for uid in (self.user_a, self.user_b):
            with self.conn.cursor() as cur:
                self._enter_and_assert_app_role(cur)
                cur.execute("SELECT set_config('app.current_user_id', %s, true)", (uid,))
                cur.execute("SELECT purge_expired_extractions(%s)", (now,))
                total_ext += cur.fetchone()[0]
                cur.execute("SELECT purge_expired_audit_events(%s)", (now,))
                total_audit += cur.fetchone()[0]
            self.conn.commit()
        self.assertEqual(total_ext, 2)
        self.assertEqual(total_audit, 2)

        # Account purge on user_A leaves user_B intact (separate transaction)
        with self.conn.cursor() as cur:
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT set_config('app.current_user_id', %s, true)", (self.user_a,))
            cur.execute("SELECT purge_account(%s)", (self.user_a,))
            cur.execute("SELECT COUNT(*) FROM sources")
            self.assertEqual(cur.fetchone()[0], 0)
        self.conn.commit()

        with self.conn.cursor() as cur:
            self._enter_and_assert_app_role(cur)
            cur.execute("SELECT set_config('app.current_user_id', %s, true)", (self.user_b,))
            cur.execute("SELECT COUNT(*) FROM sources")
            self.assertEqual(cur.fetchone()[0], 1)
            cur.execute("SELECT purge_account(%s)", (self.user_b,))
        self.conn.commit()

    def test_postgres_orca_repository_full_crud_concurrency_and_token_lookup(self) -> None:
        """Exercises real PostgresOrcaRepository under non-superuser role `orca_app`."""
        def _app_conn() -> object:
            c = psycopg.connect(DSN, autocommit=False)
            with c.cursor() as cur:
                cur.execute("SET LOCAL ROLE orca_app")
            return c

        repo = PostgresOrcaRepository(_app_conn)
        self.assertEqual(repo.verify_startup_role(), "orca_app")

        try:
            # 1. Retention CRUD
            pol = repo.set_retention_policy(self.user_a, 14, audit_retention_days=180)
            self.assertEqual(pol["retention_days"], 14)
            self.assertEqual(pol["audit_retention_days"], 180)
            self.assertEqual(repo.get_retention_policy(self.user_b)["retention_days"], 30)

            # 2. Source sync, extraction create/retrieve, and cross-user isolation
            src_a = repo.sync_sources(
                self.user_a,
                [SourceSyncItem(external_id="PG-A1", kind="browser_tab", title="User A Tab")],
            )[0]
            src_b = repo.sync_sources(
                self.user_b,
                [SourceSyncItem(external_id="PG-B1", kind="browser_tab", title="User B Secret")],
            )[0]
            repo.store_extraction(
                self.user_a,
                src_a["id"],
                ExtractRequest(extraction_text="Alpha secret 111", spans=[]),
            )
            repo.store_extraction(
                self.user_b,
                src_b["id"],
                ExtractRequest(extraction_text="Beta secret 222", spans=[]),
            )
            self.assertIsNone(repo.get_source_detail(self.user_a, src_b["id"]))
            self.assertIsNone(repo.get_source_detail(self.user_b, src_a["id"]))
            self.assertFalse(repo.delete_source(self.user_a, src_b["id"]))
            self.assertEqual([s["id"] for s in repo.list_sources(self.user_a)], [src_a["id"]])
            self.assertEqual([s["id"] for s in repo.list_sources(self.user_b)], [src_b["id"]])

            # 3. Refresh token creation, lookup_refresh_token_owner, rotation & reuse revocation
            rt1 = repo.create_refresh_token(self.user_a, "dev-pg")
            owner, rt2 = repo.rotate_refresh_token(rt1, "dev-pg")
            self.assertEqual(owner, self.user_a)
            self.assertNotEqual(rt1, rt2)
            with self.assertRaises(InvalidRefreshTokenError):
                repo.rotate_refresh_token(rt1, "dev-pg")
            with self.assertRaises(InvalidRefreshTokenError):
                repo.rotate_refresh_token(rt2, "dev-pg")

            # 4. Concurrent multi-threaded access must never leak across users
            errors: list[Exception] = []

            def _worker(uid: str, expected_id: str, forbidden_id: str) -> None:
                try:
                    for _ in range(5):
                        ids = [s["id"] for s in repo.list_sources(uid)]
                        assert expected_id in ids and forbidden_id not in ids
                        assert repo.get_source_detail(uid, forbidden_id) is None
                except Exception as exc:
                    errors.append(exc)

            threads = [
                threading.Thread(target=_worker, args=(self.user_a, src_a["id"], src_b["id"])),
                threading.Thread(target=_worker, args=(self.user_b, src_b["id"], src_a["id"])),
                threading.Thread(target=_worker, args=(self.user_a, src_a["id"], src_b["id"])),
                threading.Thread(target=_worker, args=(self.user_b, src_b["id"], src_a["id"])),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [], f"Concurrent RLS leakage errors: {errors}")

            # 5. File import, delete_source, and audit UUID check
            imp = repo.import_text_file(self.user_a, "note.txt", "Postgres note line")
            self.assertEqual(imp["ocr_engine"], "plain_text_import")
            self.assertTrue(repo.delete_source(self.user_a, src_a["id"]))
            self.assertIsNone(repo.get_source_detail(self.user_a, src_a["id"]))
            self.assertTrue(repo.list_audit_events(self.user_a))
        finally:
            repo.purge_account(self.user_a)
            repo.purge_account(self.user_b)


if __name__ == "__main__":
    unittest.main()
