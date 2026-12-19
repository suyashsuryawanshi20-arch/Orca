"""Production PostgreSQL RLS session helper (ORCA Phase 5 hardened).

Connects using a non-superuser, non-owner, NOBYPASSRLS login role (e.g. `orca_api`
member of `orca_app`), validates that role immediately via `assert_postgres_rls_role()`,
wraps every per-tenant transaction with bound `set_config('app.current_user_id', %s, true)`,
and resets `app.current_user_id` + rolls back on error so pooled connections cannot leak
tenant context across requests.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Iterator

from backend.security import assert_postgres_rls_role


class PostgresRlsSessionManager:
    """Transaction-scoped RLS helper over any DB-API 2.0 / psycopg connection factory."""

    def __init__(self, conn_factory: Any) -> None:
        self._conn_factory = conn_factory
        self.verified_role: str | None = None

    def verify_startup_role(self) -> str:
        conn = self._conn_factory()
        try:
            role = assert_postgres_rls_role(conn)
            self.verified_role = role
            return role
        finally:
            conn.close()

    @contextmanager
    def tenant_cursor(self, user_id: str) -> Iterator[Any]:
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id must be non-empty")
        conn = self._conn_factory()
        try:
            # Always verify role on checkout if startup verification hasn't passed yet.
            if self.verified_role is None:
                self.verified_role = assert_postgres_rls_role(conn)
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
                try:
                    yield cur
                finally:
                    # Explicit tenant context scrub before returning/closing (defense in depth).
                    cur.execute("SELECT set_config('app.current_user_id', '', true)")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
