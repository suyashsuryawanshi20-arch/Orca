"""Production PostgreSQL RLS repository implementation (ORCA Phase 5.1).

Implements the full `OrcaRepository` CRUD contract on PostgreSQL using
transaction-scoped RLS:
- Connects as a non-superuser, non-owner, NOBYPASSRLS login role (`orca_api` member of `orca_app`).
- Asserts role safety via `assert_postgres_rls_role()` at startup and before first checkout.
- Wraps every tenant operation with bound `set_config('app.current_user_id', %s, true)`.
- Explicitly scrubs `app.current_user_id` back to `''` in `finally` and rolls back on errors
  so pooled connections (including PgBouncer transaction pooling) cannot leak context.
- Enforces UUID-only `audit_events.source_ref` and client-attested C1b bounds checks.
"""

from __future__ import annotations

import json
import re
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from backend.auth import REFRESH_TOKEN_TTL_SECONDS, generate_refresh_token, hash_token
from backend.models import ExtractRequest, SourceSyncItem
from backend.repository import (
    BoundsViolationError,
    DesktopFileNotImplementedError,
    GrantRevokedError,
    InvalidRefreshTokenError,
)
from backend.security import (
    assert_postgres_rls_role,
    is_bounds_within_rect,
    log_security_event,
    wrap_untrusted_content,
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _as_dt(val: Any) -> datetime:
    if isinstance(val, datetime):
        return val.astimezone(timezone.utc) if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _as_json_obj(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


def build_psycopg_conn_factory(dsn: str) -> Any:
    """Create a lazy psycopg connection factory from `ORCA_POSTGRES_DSN` (fails closed)."""
    if not dsn or not dsn.strip():
        raise RuntimeError("ORCA_POSTGRES_DSN must be set when ORCA_DB_BACKEND=postgres")
    try:
        import psycopg  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("psycopg is required when ORCA_DB_BACKEND=postgres") from exc

    def _factory() -> Any:
        return psycopg.connect(dsn, autocommit=False)

    return _factory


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
            if self.verified_role is None:
                self.verified_role = assert_postgres_rls_role(conn)
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
                yield cur
                # Only scrub on normal exit; on exception, rollback clears both aborted
                # transaction state and transaction-local `set_config(..., true)` cleanly.
                cur.execute("SELECT set_config('app.current_user_id', '', true)")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def raw_cursor(self) -> Iterator[Any]:
        """Minimal unscoped cursor ONLY for SECURITY DEFINER lookups (e.g. token owner hash)."""
        conn = self._conn_factory()
        try:
            if self.verified_role is None:
                self.verified_role = assert_postgres_rls_role(conn)
            with conn.cursor() as cur:
                yield cur
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


class PostgresOrcaRepository:
    """Full PostgreSQL CRUD repository enforcing transaction-scoped FORCE RLS."""

    def __init__(self, conn_factory: Any) -> None:
        self._sessions = PostgresRlsSessionManager(conn_factory)

    def verify_startup_role(self) -> str:
        return self._sessions.verify_startup_role()

    def close(self) -> None:
        # Connections are checked out and closed per transaction.
        return None

    # ------------------------------------------------------------------
    # Retention policy (D4 extraction 30d default; audit 365d default)
    # ------------------------------------------------------------------

    def get_retention_policy(self, user_id: str) -> dict[str, Any]:
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT retention_days, audit_retention_days, updated_at "
                "FROM user_retention_policies WHERE user_id = %s",
                (user_id,),
            )
            row = cur.fetchone()
        if row is None:
            return {"retention_days": 30, "audit_retention_days": 365, "updated_at": _iso(_utc_now())}
        return {
            "retention_days": int(row[0]),
            "audit_retention_days": int(row[1]),
            "updated_at": _iso(_as_dt(row[2])),
        }

    def set_retention_policy(
        self,
        user_id: str,
        retention_days: int,
        audit_retention_days: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = now or _utc_now()
        current = self.get_retention_policy(user_id)
        audit_days = audit_retention_days if audit_retention_days is not None else current["audit_retention_days"]
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                """
                INSERT INTO user_retention_policies (user_id, retention_days, audit_retention_days, updated_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (user_id) DO UPDATE SET
                    retention_days = EXCLUDED.retention_days,
                    audit_retention_days = EXCLUDED.audit_retention_days,
                    updated_at = EXCLUDED.updated_at
                """,
                (user_id, retention_days, audit_days, ts),
            )
        return {"retention_days": retention_days, "audit_retention_days": audit_days, "updated_at": _iso(ts)}

    # ------------------------------------------------------------------
    # Refresh tokens (device-bound, rotating, family-revocable)
    # ------------------------------------------------------------------

    def create_refresh_token(
        self,
        user_id: str,
        device_id: str,
        *,
        family_id: str | None = None,
        ttl_seconds: int = REFRESH_TOKEN_TTL_SECONDS,
        now: datetime | None = None,
    ) -> str:
        raw, token_hash = generate_refresh_token()
        current = (now or _utc_now()).astimezone(timezone.utc)
        expires = current + timedelta(seconds=ttl_seconds)
        fam = family_id or str(uuid.uuid4())
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                """
                INSERT INTO refresh_tokens (id, user_id, device_id, family_id, token_hash, issued_at, expires_at, revoked_at, replaced_by_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, NULL, NULL)
                """,
                (str(uuid.uuid4()), user_id, device_id, fam, token_hash, current, expires),
            )
        return raw

    def rotate_refresh_token(
        self,
        raw_token: str,
        device_id: str,
        now: datetime | None = None,
    ) -> tuple[str, str]:
        current = (now or _utc_now()).astimezone(timezone.utc)
        token_hash = hash_token(raw_token)
        # Resolve owner via narrow SECURITY DEFINER function before entering RLS scope.
        with self._sessions.raw_cursor() as cur:
            cur.execute("SELECT lookup_refresh_token_owner(%s)", (token_hash,))
            owner_row = cur.fetchone()
        if owner_row is None or not owner_row[0]:
            raise InvalidRefreshTokenError("Invalid refresh token")
        user_id = str(owner_row[0])

        pending_error: InvalidRefreshTokenError | None = None
        new_raw = ""
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT id, device_id, family_id, expires_at, revoked_at "
                "FROM refresh_tokens WHERE token_hash = %s FOR UPDATE",
                (token_hash,),
            )
            row = cur.fetchone()
            if row is None:
                pending_error = InvalidRefreshTokenError("Invalid refresh token")
            else:
                tok_id, row_device, family_id, expires_at, revoked_at = row
                if revoked_at is not None:
                    # Commit family revocation BEFORE raising InvalidRefreshTokenError!
                    cur.execute(
                        "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, %s) WHERE family_id = %s",
                        (current, family_id),
                    )
                    pending_error = InvalidRefreshTokenError("Refresh token reused; family revoked")
                elif row_device != device_id:
                    pending_error = InvalidRefreshTokenError("Refresh token device mismatch")
                elif _as_dt(expires_at) <= current:
                    cur.execute("UPDATE refresh_tokens SET revoked_at = %s WHERE id = %s", (current, tok_id))
                    pending_error = InvalidRefreshTokenError("Refresh token expired")
                else:
                    new_raw, new_hash = generate_refresh_token()
                    new_id = str(uuid.uuid4())
                    expires = current + timedelta(seconds=REFRESH_TOKEN_TTL_SECONDS)
                    cur.execute(
                        """
                        INSERT INTO refresh_tokens (id, user_id, device_id, family_id, token_hash, issued_at, expires_at, revoked_at, replaced_by_id)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, NULL, NULL)
                        """,
                        (new_id, user_id, device_id, family_id, new_hash, current, expires),
                    )
                    cur.execute(
                        "UPDATE refresh_tokens SET revoked_at = %s, replaced_by_id = %s WHERE id = %s",
                        (current, new_id, tok_id),
                    )
        if pending_error is not None:
            raise pending_error
        return user_id, new_raw

    def revoke_refresh_token(self, raw_token: str, user_id: str, now: datetime | None = None) -> bool:
        current = now or _utc_now()
        token_hash = hash_token(raw_token)
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT family_id FROM refresh_tokens WHERE token_hash = %s AND user_id = %s",
                (token_hash, user_id),
            )
            row = cur.fetchone()
            if row is None:
                return False
            cur.execute(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, %s) "
                "WHERE family_id = %s AND user_id = %s",
                (current, row[0], user_id),
            )
            return True

    # ------------------------------------------------------------------
    # Sources & extractions
    # ------------------------------------------------------------------

    def sync_sources(self, user_id: str, items: list[SourceSyncItem], now: datetime | None = None) -> list[dict[str, Any]]:
        ts = (now or _utc_now()).astimezone(timezone.utc)
        results: list[dict[str, Any]] = []
        with self._sessions.tenant_cursor(user_id) as cur:
            for item in items:
                rect_json = json.dumps(item.approved_rect.model_dump()) if item.approved_rect else None
                cur.execute(
                    "SELECT id FROM sources WHERE user_id = %s AND external_id = %s",
                    (user_id, item.external_id),
                )
                existing = cur.fetchone()
                if existing is None:
                    source_id = str(uuid.uuid4())
                    cur.execute(
                        """
                        INSERT INTO sources (id, user_id, external_id, kind, title, app_name, window_id, approved_rect, created_at, updated_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                        """,
                        (source_id, user_id, item.external_id, item.kind, item.title, item.app_name, item.window_id, rect_json, ts, ts),
                    )
                else:
                    source_id = str(existing[0])
                    cur.execute(
                        """
                        UPDATE sources
                        SET kind = %s, title = %s, app_name = %s, window_id = %s, approved_rect = %s::jsonb, updated_at = %s
                        WHERE id = %s AND user_id = %s
                        """,
                        (item.kind, item.title, item.app_name, item.window_id, rect_json, ts, source_id, user_id),
                    )

                cur.execute(
                    "SELECT id FROM source_grants WHERE user_id = %s AND source_id = %s AND revoked_at IS NULL",
                    (user_id, source_id),
                )
                active_grant = cur.fetchone()
                if item.granted:
                    if active_grant is None:
                        cur.execute(
                            "INSERT INTO source_grants (id, user_id, source_id, approved_rect, granted_at, revoked_at) "
                            "VALUES (%s, %s, %s, %s::jsonb, %s, NULL)",
                            (str(uuid.uuid4()), user_id, source_id, rect_json, ts),
                        )
                    else:
                        cur.execute(
                            "UPDATE source_grants SET approved_rect = %s::jsonb WHERE id = %s AND user_id = %s",
                            (rect_json, active_grant[0], user_id),
                        )
                elif active_grant is not None:
                    cur.execute(
                        "UPDATE source_grants SET revoked_at = %s WHERE id = %s AND user_id = %s",
                        (ts, active_grant[0], user_id),
                    )

                self._insert_audit(
                    cur,
                    user_id=user_id,
                    source_id=source_id,
                    source_ref=source_id,
                    event_type="source_synced",
                    captured_bounds=None,
                    metadata={"kind": item.kind, "granted": item.granted},
                    timestamp=ts,
                )
                cur.execute(
                    "SELECT id, external_id, kind, title, app_name, window_id, approved_rect, created_at, updated_at "
                    "FROM sources WHERE id = %s AND user_id = %s",
                    (source_id, user_id),
                )
                results.append(self._serialize_source(cur.fetchone(), granted=item.granted))
        return results

    def store_extraction(
        self,
        user_id: str,
        source_id: str,
        payload: ExtractRequest,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        current = (now or _utc_now()).astimezone(timezone.utc)
        retention_days = self.get_retention_policy(user_id)["retention_days"]
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT id, kind, approved_rect FROM sources WHERE id = %s AND user_id = %s",
                (source_id, user_id),
            )
            src = cur.fetchone()
            if src is None:
                return None
            _, kind, src_rect = src
            if kind == "desktop_file":
                raise DesktopFileNotImplementedError("desktop_file extraction is not implemented in Phase 1.5b (501)")

            cur.execute(
                "SELECT id, approved_rect FROM source_grants "
                "WHERE source_id = %s AND user_id = %s AND revoked_at IS NULL",
                (source_id, user_id),
            )
            grant = cur.fetchone()
            if grant is None:
                raise GrantRevokedError("Source grant is not active")

            captured_bounds_dict = payload.captured_bounds.model_dump() if payload.captured_bounds else None
            pending_bounds_error: BoundsViolationError | None = None
            if kind == "desktop_window":
                approved_rect = _as_json_obj(grant[1]) or _as_json_obj(src_rect)
                if captured_bounds_dict is None or approved_rect is None:
                    self._insert_audit(
                        cur,
                        user_id=user_id,
                        source_id=source_id,
                        source_ref=source_id,
                        event_type="capture_rejected_bounds",
                        captured_bounds=captured_bounds_dict,
                        metadata={"reason": "missing_bounds", "attested_by": "client"},
                        timestamp=current,
                    )
                    pending_bounds_error = BoundsViolationError(
                        "desktop_window extraction requires captured_bounds within approved rect"
                    )
                elif not is_bounds_within_rect(captured_bounds_dict, approved_rect):
                    self._insert_audit(
                        cur,
                        user_id=user_id,
                        source_id=source_id,
                        source_ref=source_id,
                        event_type="capture_rejected_bounds",
                        captured_bounds=captured_bounds_dict,
                        metadata={"reason": "outside_approved_rect", "attested_by": "client"},
                        timestamp=current,
                    )
                    pending_bounds_error = BoundsViolationError(
                        "captured_bounds exceeds approved window rect (C1b, client-attested)"
                    )

            if pending_bounds_error is None:
                captured_dt = (payload.captured_at or current).astimezone(timezone.utc)
                expires_dt = captured_dt + timedelta(days=retention_days)
                confs = [s.ocr_confidence for s in payload.spans if s.ocr_confidence is not None]
                avg_conf = (sum(confs) / len(confs)) if confs else None
                extraction_id = str(uuid.uuid4())
                cur.execute(
                    """
                    INSERT INTO extractions (id, user_id, source_id, extraction_text, ocr_engine, avg_confidence, captured_bounds, captured_at, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    """,
                    (
                        extraction_id,
                        user_id,
                        source_id,
                        payload.extraction_text,
                        payload.ocr_engine,
                        avg_conf,
                        json.dumps(captured_bounds_dict) if captured_bounds_dict else None,
                        captured_dt,
                        expires_dt,
                    ),
                )
                stored_spans: list[dict[str, Any]] = []
                for span in payload.spans:
                    span_id = str(uuid.uuid4())
                    bbox_dict = span.bbox.model_dump() if span.bbox else None
                    cur.execute(
                        """
                        INSERT INTO spans (id, user_id, extraction_id, text, char_start, char_end, bbox, ocr_confidence)
                        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                        """,
                        (
                            span_id,
                            user_id,
                            extraction_id,
                            span.text,
                            span.char_start,
                            span.char_end,
                            json.dumps(bbox_dict) if bbox_dict else None,
                            span.ocr_confidence,
                        ),
                    )
                    stored_spans.append(
                        {
                            "id": span_id,
                            "text": span.text,
                            "char_start": span.char_start,
                            "char_end": span.char_end,
                            "bbox": bbox_dict,
                            "ocr_confidence": span.ocr_confidence,
                        }
                    )
                if captured_bounds_dict is not None:
                    self._insert_audit(
                        cur,
                        user_id=user_id,
                        source_id=source_id,
                        source_ref=source_id,
                        event_type="capture_audit",
                        captured_bounds=captured_bounds_dict,
                        metadata={"kind": kind, "span_count": len(stored_spans), "attested_by": "client"},
                        timestamp=captured_dt,
                    )
                self._insert_audit(
                    cur,
                    user_id=user_id,
                    source_id=source_id,
                    source_ref=source_id,
                    event_type="extraction_stored",
                    captured_bounds=captured_bounds_dict,
                    metadata={"extraction_id": extraction_id, "span_count": len(stored_spans)},
                    timestamp=captured_dt,
                )
        if pending_bounds_error is not None:
            raise pending_bounds_error
        log_security_event("extraction_stored", user_id=user_id, source_id=source_id, span_count=len(stored_spans))
        return {
            "id": extraction_id,
            "source_id": source_id,
            "extraction_text": payload.extraction_text,
            "untrusted_envelope": wrap_untrusted_content(payload.extraction_text, source_id=source_id, kind=kind),
            "ocr_engine": payload.ocr_engine,
            "avg_confidence": avg_conf,
            "captured_bounds": captured_bounds_dict,
            "captured_at": _iso(captured_dt),
            "expires_at": _iso(expires_dt),
            "spans": stored_spans,
        }

    def import_text_file(
        self,
        user_id: str,
        filename: str,
        content: str,
        *,
        external_id: str | None = None,
        engine: str = "plain_text_import",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        from backend.qa import build_line_spans

        current = (now or _utc_now()).astimezone(timezone.utc)
        retention_days = self.get_retention_policy(user_id)["retention_days"]
        expires_dt = current + timedelta(days=retention_days)
        source_id = str(uuid.uuid4())
        extraction_id = str(uuid.uuid4())
        ext_id = external_id or f"file:{uuid.uuid4()}"
        spans = build_line_spans(content)
        stored_spans: list[dict[str, Any]] = []
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                """
                INSERT INTO sources (id, user_id, external_id, kind, title, app_name, window_id, approved_rect, created_at, updated_at)
                VALUES (%s, %s, %s, 'desktop_file', %s, %s, NULL, NULL, %s, %s)
                """,
                (source_id, user_id, ext_id, filename, engine, current, current),
            )
            cur.execute(
                "INSERT INTO source_grants (id, user_id, source_id, approved_rect, granted_at, revoked_at) "
                "VALUES (%s, %s, %s, NULL, %s, NULL)",
                (str(uuid.uuid4()), user_id, source_id, current),
            )
            cur.execute(
                """
                INSERT INTO extractions (id, user_id, source_id, extraction_text, ocr_engine, avg_confidence, captured_bounds, captured_at, expires_at)
                VALUES (%s, %s, %s, %s, %s, NULL, NULL, %s, %s)
                """,
                (extraction_id, user_id, source_id, content, engine, current, expires_dt),
            )
            for sp in spans:
                sid = str(uuid.uuid4())
                cur.execute(
                    "INSERT INTO spans (id, user_id, extraction_id, text, char_start, char_end, bbox, ocr_confidence) "
                    "VALUES (%s, %s, %s, %s, %s, %s, NULL, NULL)",
                    (sid, user_id, extraction_id, sp["text"], sp["char_start"], sp["char_end"]),
                )
                stored_spans.append({"id": sid, **sp})
            self._insert_audit(
                cur,
                user_id=user_id,
                source_id=source_id,
                source_ref=source_id,
                event_type="source_synced",
                captured_bounds=None,
                metadata={"kind": "desktop_file", "granted": True, "imported": True, "engine": engine},
                timestamp=current,
            )
        return {
            "id": extraction_id,
            "source_id": source_id,
            "extraction_text": content,
            "untrusted_envelope": wrap_untrusted_content(content, source_id=source_id, kind="desktop_file"),
            "ocr_engine": engine,
            "avg_confidence": None,
            "captured_bounds": None,
            "captured_at": _iso(current),
            "expires_at": _iso(expires_dt),
            "spans": stored_spans,
        }

    def list_sources(self, user_id: str) -> list[dict[str, Any]]:
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                """
                SELECT s.id, s.external_id, s.kind, s.title, s.app_name, s.window_id,
                       s.approved_rect, s.created_at, s.updated_at,
                       EXISTS(
                           SELECT 1 FROM source_grants g
                           WHERE g.source_id = s.id AND g.user_id = %s AND g.revoked_at IS NULL
                       ) AS is_granted
                FROM sources s
                WHERE s.user_id = %s
                ORDER BY s.updated_at DESC, s.created_at DESC
                """,
                (user_id, user_id),
            )
            rows = cur.fetchall()
        return [self._serialize_source(r[:9], granted=bool(r[9])) for r in rows]

    def list_active_corpus(self, user_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
        cutoff = (now or _utc_now()).astimezone(timezone.utc)
        entries: list[dict[str, Any]] = []
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                """
                SELECT s.id, s.external_id, s.kind, s.title, s.app_name, s.window_id,
                       s.approved_rect, s.created_at, s.updated_at
                FROM sources s
                INNER JOIN source_grants g
                    ON g.source_id = s.id AND g.user_id = s.user_id AND g.revoked_at IS NULL
                WHERE s.user_id = %s
                ORDER BY s.updated_at DESC
                """,
                (user_id,),
            )
            sources = cur.fetchall()
            for src in sources:
                cur.execute(
                    "SELECT id, extraction_text, captured_at, expires_at FROM extractions "
                    "WHERE source_id = %s AND user_id = %s ORDER BY captured_at DESC LIMIT 1",
                    (src[0], user_id),
                )
                ext = cur.fetchone()
                if ext is None or _as_dt(ext[3]) <= cutoff:
                    continue
                cur.execute(
                    "SELECT id, text, char_start, char_end, bbox, ocr_confidence "
                    "FROM spans WHERE extraction_id = %s AND user_id = %s ORDER BY char_start ASC",
                    (ext[0], user_id),
                )
                span_rows = cur.fetchall()
                entries.append(
                    {
                        "source": self._serialize_source(src, granted=True),
                        "extraction_id": str(ext[0]),
                        "extraction_text": ext[1],
                        "captured_at": _iso(_as_dt(ext[2])),
                        "expires_at": _iso(_as_dt(ext[3])),
                        "spans": [
                            {
                                "id": str(s[0]),
                                "text": s[1],
                                "char_start": int(s[2]),
                                "char_end": int(s[3]),
                                "bbox": _as_json_obj(s[4]),
                                "ocr_confidence": s[5],
                            }
                            for s in span_rows
                        ],
                    }
                )
        return entries

    def get_source_detail(self, user_id: str, source_id: str) -> dict[str, Any] | None:
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT id, external_id, kind, title, app_name, window_id, approved_rect, created_at, updated_at "
                "FROM sources WHERE id = %s AND user_id = %s",
                (source_id, user_id),
            )
            src = cur.fetchone()
            if src is None:
                return None
            cur.execute(
                "SELECT id FROM source_grants WHERE source_id = %s AND user_id = %s AND revoked_at IS NULL",
                (source_id, user_id),
            )
            is_granted = cur.fetchone() is not None
            cur.execute(
                "SELECT id, source_id, extraction_text, ocr_engine, avg_confidence, captured_bounds, captured_at, expires_at "
                "FROM extractions WHERE source_id = %s AND user_id = %s ORDER BY captured_at DESC LIMIT 1",
                (source_id, user_id),
            )
            ext = cur.fetchone()
            latest = None
            if ext is not None:
                cur.execute(
                    "SELECT id, text, char_start, char_end, bbox, ocr_confidence "
                    "FROM spans WHERE extraction_id = %s AND user_id = %s ORDER BY char_start ASC",
                    (ext[0], user_id),
                )
                spans = cur.fetchall()
                latest = {
                    "id": str(ext[0]),
                    "source_id": str(ext[1]),
                    "extraction_text": ext[2],
                    "untrusted_envelope": wrap_untrusted_content(ext[2], source_id=str(src[0]), kind=src[2]),
                    "ocr_engine": ext[3],
                    "avg_confidence": ext[4],
                    "captured_bounds": _as_json_obj(ext[5]),
                    "captured_at": _iso(_as_dt(ext[6])),
                    "expires_at": _iso(_as_dt(ext[7])),
                    "spans": [
                        {
                            "id": str(s[0]),
                            "text": s[1],
                            "char_start": int(s[2]),
                            "char_end": int(s[3]),
                            "bbox": _as_json_obj(s[4]),
                            "ocr_confidence": s[5],
                        }
                        for s in spans
                    ],
                }
        return {"source": self._serialize_source(src, granted=is_granted), "latest_extraction": latest}

    def delete_source(self, user_id: str, source_id: str, now: datetime | None = None) -> bool:
        ts = now or _utc_now()
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute("DELETE FROM sources WHERE id = %s AND user_id = %s", (source_id, user_id))
            if cur.rowcount == 0:
                return False
            self._insert_audit(
                cur,
                user_id=user_id,
                source_id=None,
                source_ref=source_id,
                event_type="source_deleted",
                captured_bounds=None,
                metadata={"hard_delete": True},
                timestamp=ts,
            )
        return True

    def purge_account(self, user_id: str) -> dict[str, int]:
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute("DELETE FROM sources WHERE user_id = %s", (user_id,))
            sources_deleted = max(0, cur.rowcount)
            cur.execute("DELETE FROM audit_events WHERE user_id = %s", (user_id,))
            audits_deleted = max(0, cur.rowcount)
            cur.execute("DELETE FROM refresh_tokens WHERE user_id = %s", (user_id,))
            tokens_deleted = max(0, cur.rowcount)
            cur.execute("DELETE FROM user_retention_policies WHERE user_id = %s", (user_id,))
            policies_deleted = max(0, cur.rowcount)
        return {
            "sources_deleted": sources_deleted,
            "audits_deleted": audits_deleted,
            "tokens_deleted": tokens_deleted,
            "policies_deleted": policies_deleted,
        }

    def purge_expired_extractions(self, now: datetime | None = None) -> int:
        cutoff = now or _utc_now()
        with self._sessions.raw_cursor() as cur:
            cur.execute("SELECT user_id FROM list_retention_user_ids()")
            user_ids = [str(r[0]) for r in cur.fetchall()]
        total = 0
        for uid in user_ids:
            with self._sessions.tenant_cursor(uid) as cur:
                cur.execute("SELECT purge_expired_extractions(%s)", (cutoff,))
                total += int(cur.fetchone()[0])
        return total

    def purge_expired_audit_events(self, now: datetime | None = None) -> int:
        cutoff = now or _utc_now()
        with self._sessions.raw_cursor() as cur:
            cur.execute("SELECT user_id FROM list_retention_user_ids()")
            user_ids = [str(r[0]) for r in cur.fetchall()]
        total = 0
        for uid in user_ids:
            with self._sessions.tenant_cursor(uid) as cur:
                cur.execute("SELECT purge_expired_audit_events(%s)", (cutoff,))
                total += int(cur.fetchone()[0])
        return total

    def list_audit_events(self, user_id: str) -> list[dict[str, Any]]:
        with self._sessions.tenant_cursor(user_id) as cur:
            cur.execute(
                "SELECT id, source_id, source_ref, event_type, captured_bounds, metadata, timestamp "
                "FROM audit_events WHERE user_id = %s ORDER BY timestamp DESC",
                (user_id,),
            )
            rows = cur.fetchall()
        return [
            {
                "id": str(r[0]),
                "source_id": str(r[1]) if r[1] is not None else None,
                "source_ref": str(r[2]),
                "event_type": str(r[3]),
                "captured_bounds": _as_json_obj(r[4]),
                "metadata": _as_json_obj(r[5]) or {},
                "timestamp": _iso(_as_dt(r[6])),
            }
            for r in rows
        ]

    @staticmethod
    def _insert_audit(
        cur: Any,
        *,
        user_id: str,
        source_id: str | None,
        source_ref: str,
        event_type: str,
        captured_bounds: dict[str, Any] | None,
        metadata: dict[str, Any],
        timestamp: datetime,
    ) -> None:
        if not _UUID_RE.match(source_ref):
            raise ValueError("audit_events.source_ref must be a UUID with no content or titles")
        cur.execute(
            """
            INSERT INTO audit_events (id, user_id, source_id, source_ref, event_type, captured_bounds, metadata, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
            """,
            (
                str(uuid.uuid4()),
                user_id,
                source_id,
                source_ref,
                event_type,
                json.dumps(captured_bounds) if captured_bounds else None,
                json.dumps(metadata),
                timestamp,
            ),
        )

    @staticmethod
    def _serialize_source(row: Any, *, granted: bool) -> dict[str, Any]:
        return {
            "id": str(row[0]),
            "external_id": str(row[1]),
            "kind": str(row[2]),
            "title": str(row[3]),
            "app_name": str(row[4]) if row[4] is not None else None,
            "window_id": str(row[5]) if row[5] is not None else None,
            "approved_rect": _as_json_obj(row[6]),
            "granted": granted,
            "created_at": _iso(_as_dt(row[7])),
            "updated_at": _iso(_as_dt(row[8])),
        }
