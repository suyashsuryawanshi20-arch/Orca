"""Repository layer for ORCA Phase 1.5b backend.

Production target: PostgreSQL with RLS (see `db/001_schema.sql`).
Local runnable mirror: SQLite with `PRAGMA foreign_keys = ON` and strict
`WHERE user_id = ?` scoping on every single query.

IMPORTANT (C1b client-attested audit):
`captured_bounds` in `audit_events` is client-attested. The backend checks it
against `approved_rect`, but cannot independently prove which OS pixels were read
on the user's device. See `docs/security_architecture.md`.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.auth import REFRESH_TOKEN_TTL_SECONDS, generate_refresh_token, hash_token
from backend.models import ExtractRequest, SourceSyncItem
from backend.security import is_bounds_within_rect, log_security_event, wrap_untrusted_content

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(ts: str) -> datetime:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS user_retention_policies (
    user_id              TEXT PRIMARY KEY CHECK (trim(user_id) <> ''),
    retention_days       INTEGER NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    audit_retention_days INTEGER NOT NULL DEFAULT 365 CHECK (audit_retention_days BETWEEN 30 AND 3650),
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    device_id       TEXT NOT NULL,
    family_id       TEXT NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE,
    issued_at       TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    revoked_at      TEXT,
    replaced_by_id  TEXT REFERENCES refresh_tokens(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS sources (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    external_id     TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('browser_tab', 'desktop_window', 'desktop_file')),
    title           TEXT NOT NULL,
    app_name        TEXT,
    window_id       TEXT,
    approved_rect   TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    UNIQUE (user_id, external_id),
    CHECK (kind <> 'desktop_window' OR (window_id IS NOT NULL AND approved_rect IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS source_grants (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    source_id       TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    approved_rect   TEXT,
    granted_at      TEXT NOT NULL,
    revoked_at      TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_active_source_grant
    ON source_grants (user_id, source_id)
    WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS extractions (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    source_id       TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    extraction_text TEXT NOT NULL,
    ocr_engine      TEXT,
    avg_confidence  REAL CHECK (avg_confidence IS NULL OR (avg_confidence >= 0.0 AND avg_confidence <= 1.0)),
    captured_bounds TEXT,
    captured_at     TEXT NOT NULL,
    expires_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_extractions_user_expires
    ON extractions (user_id, expires_at);

CREATE TABLE IF NOT EXISTS spans (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    extraction_id   TEXT NOT NULL REFERENCES extractions(id) ON DELETE CASCADE,
    text            TEXT NOT NULL,
    char_start      INTEGER NOT NULL CHECK (char_start >= 0),
    char_end        INTEGER NOT NULL CHECK (char_end >= char_start),
    bbox            TEXT,
    ocr_confidence  REAL CHECK (ocr_confidence IS NULL OR (ocr_confidence >= 0.0 AND ocr_confidence <= 1.0)),
    CHECK (length(text) = (char_end - char_start))
);

CREATE TABLE IF NOT EXISTS audit_events (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL CHECK (trim(user_id) <> ''),
    source_id       TEXT REFERENCES sources(id) ON DELETE SET NULL,
    source_ref      TEXT NOT NULL,
    event_type      TEXT NOT NULL CHECK (
        event_type IN (
            'source_synced',
            'capture_audit',
            'capture_rejected_bounds',
            'extraction_stored',
            'source_deleted',
            'retention_purge',
            'audit_retention_purge'
        )
    ),
    captured_bounds TEXT,
    metadata        TEXT NOT NULL DEFAULT '{}',
    timestamp       TEXT NOT NULL
);
"""


class BoundsViolationError(Exception):
    """Raised when client-attested captured_bounds falls outside approved window rect (C1b)."""


class GrantRevokedError(Exception):
    """Raised when attempting to extract from a source whose grant is inactive/revoked."""


class DesktopFileNotImplementedError(Exception):
    """Raised when attempting to extract from a desktop_file source (Phase 1.5b returns 501)."""


class InvalidRefreshTokenError(Exception):
    """Raised when a refresh token is invalid, expired, revoked, or bound to a different device."""


class OrcaRepository:
    def __init__(self, db_path: str = ":memory:") -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON;")
        self._conn.executescript(SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Retention policy (D4 extraction default 30d; audit default 365d)
    # ------------------------------------------------------------------

    def get_retention_policy(self, user_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT retention_days, audit_retention_days, updated_at FROM user_retention_policies WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if row is None:
                return {
                    "retention_days": 30,
                    "audit_retention_days": 365,
                    "updated_at": _iso(_utc_now()),
                }
            return {
                "retention_days": int(row["retention_days"]),
                "audit_retention_days": int(row["audit_retention_days"]),
                "updated_at": row["updated_at"],
            }

    def set_retention_policy(
        self,
        user_id: str,
        retention_days: int,
        audit_retention_days: int | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        ts = _iso(now or _utc_now())
        current = self.get_retention_policy(user_id)
        audit_days = audit_retention_days if audit_retention_days is not None else current["audit_retention_days"]
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO user_retention_policies (user_id, retention_days, audit_retention_days, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    retention_days = excluded.retention_days,
                    audit_retention_days = excluded.audit_retention_days,
                    updated_at = excluded.updated_at
                """,
                (user_id, retention_days, audit_days, ts),
            )
            self._conn.commit()
        return {
            "retention_days": retention_days,
            "audit_retention_days": audit_days,
            "updated_at": ts,
        }

    # ------------------------------------------------------------------
    # Device-bound, rotating, revocable refresh tokens (Item 6)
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
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO refresh_tokens (id, user_id, device_id, family_id, token_hash, issued_at, expires_at, revoked_at, replaced_by_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (str(uuid.uuid4()), user_id, device_id, fam, token_hash, _iso(current), _iso(expires)),
            )
            self._conn.commit()
        return raw

    def rotate_refresh_token(
        self,
        raw_token: str,
        device_id: str,
        now: datetime | None = None,
    ) -> tuple[str, str]:
        """Atomically rotate a device-bound refresh token.

        If a revoked/replayed token is presented, revoke the entire `family_id`.
        Returns `(user_id, new_raw_refresh_token)`.
        """
        current = (now or _utc_now()).astimezone(timezone.utc)
        ts = _iso(current)
        token_hash = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM refresh_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if row is None:
                raise InvalidRefreshTokenError("Invalid refresh token")
            if row["revoked_at"] is not None:
                # Reuse detected: revoke entire family immediately.
                self._conn.execute(
                    "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ?",
                    (ts, row["family_id"]),
                )
                self._conn.commit()
                raise InvalidRefreshTokenError("Refresh token reused; family revoked")
            if row["device_id"] != device_id:
                raise InvalidRefreshTokenError("Refresh token device mismatch")
            if _parse_iso(row["expires_at"]) <= current:
                self._conn.execute(
                    "UPDATE refresh_tokens SET revoked_at = ? WHERE id = ?",
                    (ts, row["id"]),
                )
                self._conn.commit()
                raise InvalidRefreshTokenError("Refresh token expired")

            new_raw, new_hash = generate_refresh_token()
            new_id = str(uuid.uuid4())
            expires = current + timedelta(seconds=REFRESH_TOKEN_TTL_SECONDS)
            self._conn.execute(
                """
                INSERT INTO refresh_tokens (id, user_id, device_id, family_id, token_hash, issued_at, expires_at, revoked_at, replaced_by_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (new_id, row["user_id"], device_id, row["family_id"], new_hash, ts, _iso(expires)),
            )
            self._conn.execute(
                "UPDATE refresh_tokens SET revoked_at = ?, replaced_by_id = ? WHERE id = ?",
                (ts, new_id, row["id"]),
            )
            self._conn.commit()
            return str(row["user_id"]), new_raw

    def revoke_refresh_token(self, raw_token: str, user_id: str, now: datetime | None = None) -> bool:
        ts = _iso(now or _utc_now())
        token_hash = hash_token(raw_token)
        with self._lock:
            row = self._conn.execute(
                "SELECT id, family_id FROM refresh_tokens WHERE token_hash = ? AND user_id = ?",
                (token_hash, user_id),
            ).fetchone()
            if row is None:
                return False
            self._conn.execute(
                "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE family_id = ? AND user_id = ?",
                (ts, row["family_id"], user_id),
            )
            self._conn.commit()
            return True

    # ------------------------------------------------------------------
    # Sources & extractions
    # ------------------------------------------------------------------

    def sync_sources(self, user_id: str, items: list[SourceSyncItem], now: datetime | None = None) -> list[dict[str, Any]]:
        ts = _iso(now or _utc_now())
        results: list[dict[str, Any]] = []
        with self._lock:
            for item in items:
                existing = self._conn.execute(
                    "SELECT id FROM sources WHERE user_id = ? AND external_id = ?",
                    (user_id, item.external_id),
                ).fetchone()
                rect_json = json.dumps(item.approved_rect.model_dump()) if item.approved_rect else None
                if existing is None:
                    source_id = str(uuid.uuid4())
                    self._conn.execute(
                        """
                        INSERT INTO sources (
                            id, user_id, external_id, kind, title, app_name, window_id,
                            approved_rect, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            source_id,
                            user_id,
                            item.external_id,
                            item.kind,
                            item.title,
                            item.app_name,
                            item.window_id,
                            rect_json,
                            ts,
                            ts,
                        ),
                    )
                else:
                    source_id = existing["id"]
                    self._conn.execute(
                        """
                        UPDATE sources
                        SET kind = ?, title = ?, app_name = ?, window_id = ?,
                            approved_rect = ?, updated_at = ?
                        WHERE id = ? AND user_id = ?
                        """,
                        (item.kind, item.title, item.app_name, item.window_id, rect_json, ts, source_id, user_id),
                    )

                active_grant = self._conn.execute(
                    "SELECT id FROM source_grants WHERE user_id = ? AND source_id = ? AND revoked_at IS NULL",
                    (user_id, source_id),
                ).fetchone()

                if item.granted:
                    if active_grant is None:
                        self._conn.execute(
                            """
                            INSERT INTO source_grants (id, user_id, source_id, approved_rect, granted_at, revoked_at)
                            VALUES (?, ?, ?, ?, ?, NULL)
                            """,
                            (str(uuid.uuid4()), user_id, source_id, rect_json, ts),
                        )
                    else:
                        self._conn.execute(
                            "UPDATE source_grants SET approved_rect = ? WHERE id = ? AND user_id = ?",
                            (rect_json, active_grant["id"], user_id),
                        )
                elif active_grant is not None:
                    self._conn.execute(
                        "UPDATE source_grants SET revoked_at = ? WHERE id = ? AND user_id = ?",
                        (ts, active_grant["id"], user_id),
                    )

                self._insert_audit(
                    user_id=user_id,
                    source_id=source_id,
                    source_ref=source_id,
                    event_type="source_synced",
                    captured_bounds=None,
                    metadata={"kind": item.kind, "granted": item.granted},
                    timestamp=ts,
                )
                row = self._conn.execute(
                    "SELECT * FROM sources WHERE id = ? AND user_id = ?",
                    (source_id, user_id),
                ).fetchone()
                results.append(self._serialize_source(row, granted=item.granted))
            self._conn.commit()
        return results

    def store_extraction(
        self,
        user_id: str,
        source_id: str,
        payload: ExtractRequest,
        now: datetime | None = None,
    ) -> dict[str, Any] | None:
        current = now or _utc_now()
        with self._lock:
            source = self._conn.execute(
                "SELECT * FROM sources WHERE id = ? AND user_id = ?",
                (source_id, user_id),
            ).fetchone()
            if source is None:
                return None

            if source["kind"] == "desktop_file":
                raise DesktopFileNotImplementedError(
                    "desktop_file extraction is not implemented in Phase 1.5b (501)"
                )

            grant = self._conn.execute(
                "SELECT * FROM source_grants WHERE source_id = ? AND user_id = ? AND revoked_at IS NULL",
                (source_id, user_id),
            ).fetchone()
            if grant is None:
                raise GrantRevokedError("Source grant is not active")

            captured_bounds_dict = payload.captured_bounds.model_dump() if payload.captured_bounds else None
            if source["kind"] == "desktop_window":
                approved_rect = json.loads(grant["approved_rect"] or source["approved_rect"] or "null")
                if captured_bounds_dict is None or approved_rect is None:
                    self._insert_audit(
                        user_id=user_id,
                        source_id=source_id,
                        source_ref=source_id,
                        event_type="capture_rejected_bounds",
                        captured_bounds=captured_bounds_dict,
                        metadata={"reason": "missing_bounds", "attested_by": "client"},
                        timestamp=_iso(current),
                    )
                    self._conn.commit()
                    raise BoundsViolationError("desktop_window extraction requires captured_bounds within approved rect")
                if not is_bounds_within_rect(captured_bounds_dict, approved_rect):
                    self._insert_audit(
                        user_id=user_id,
                        source_id=source_id,
                        source_ref=source_id,
                        event_type="capture_rejected_bounds",
                        captured_bounds=captured_bounds_dict,
                        metadata={"reason": "outside_approved_rect", "attested_by": "client"},
                        timestamp=_iso(current),
                    )
                    self._conn.commit()
                    log_security_event("capture_rejected_bounds", user_id=user_id, source_id=source_id)
                    raise BoundsViolationError("captured_bounds exceeds approved window rect (C1b, client-attested)")

            retention_days = self.get_retention_policy(user_id)["retention_days"]
            captured_dt = (payload.captured_at or current).astimezone(timezone.utc)
            expires_dt = captured_dt + timedelta(days=retention_days)

            confs = [s.ocr_confidence for s in payload.spans if s.ocr_confidence is not None]
            avg_conf = (sum(confs) / len(confs)) if confs else None

            extraction_id = str(uuid.uuid4())
            self._conn.execute(
                """
                INSERT INTO extractions (
                    id, user_id, source_id, extraction_text, ocr_engine,
                    avg_confidence, captured_bounds, captured_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    extraction_id,
                    user_id,
                    source_id,
                    payload.extraction_text,
                    payload.ocr_engine,
                    avg_conf,
                    json.dumps(captured_bounds_dict) if captured_bounds_dict else None,
                    _iso(captured_dt),
                    _iso(expires_dt),
                ),
            )

            stored_spans: list[dict[str, Any]] = []
            for span in payload.spans:
                span_id = str(uuid.uuid4())
                bbox_dict = span.bbox.model_dump() if span.bbox else None
                self._conn.execute(
                    """
                    INSERT INTO spans (id, user_id, extraction_id, text, char_start, char_end, bbox, ocr_confidence)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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

            audit_ts = _iso(captured_dt)
            if captured_bounds_dict is not None:
                self._insert_audit(
                    user_id=user_id,
                    source_id=source_id,
                    source_ref=source_id,
                    event_type="capture_audit",
                    captured_bounds=captured_bounds_dict,
                    metadata={"kind": source["kind"], "span_count": len(stored_spans), "attested_by": "client"},
                    timestamp=audit_ts,
                )
            self._insert_audit(
                user_id=user_id,
                source_id=source_id,
                source_ref=source_id,
                event_type="extraction_stored",
                captured_bounds=captured_bounds_dict,
                metadata={"extraction_id": extraction_id, "span_count": len(stored_spans)},
                timestamp=audit_ts,
            )
            self._conn.commit()

            log_security_event(
                "extraction_stored",
                user_id=user_id,
                source_id=source_id,
                extraction_id=extraction_id,
                span_count=len(stored_spans),
                avg_confidence=round(avg_conf, 4) if avg_conf is not None else None,
            )

            return {
                "id": extraction_id,
                "source_id": source_id,
                "extraction_text": payload.extraction_text,
                "untrusted_envelope": wrap_untrusted_content(
                    payload.extraction_text, source_id=source_id, kind=source["kind"]
                ),
                "ocr_engine": payload.ocr_engine,
                "avg_confidence": avg_conf,
                "captured_bounds": captured_bounds_dict,
                "captured_at": _iso(captured_dt),
                "expires_at": _iso(expires_dt),
                "spans": stored_spans,
            }

    def list_sources(self, user_id: str) -> list[dict[str, Any]]:
        """List all sources owned strictly by `user_id` (RLS covers SELECT in Postgres)."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT s.*,
                       EXISTS(
                           SELECT 1 FROM source_grants g
                           WHERE g.source_id = s.id AND g.user_id = ? AND g.revoked_at IS NULL
                       ) AS is_granted
                FROM sources s
                WHERE s.user_id = ?
                ORDER BY s.updated_at DESC, s.created_at DESC
                """,
                (user_id, user_id),
            ).fetchall()
            return [self._serialize_source(r, granted=bool(r["is_granted"])) for r in rows]

    def list_active_corpus(self, user_id: str, now: datetime | None = None) -> list[dict[str, Any]]:
        """Return latest non-expired extraction + spans for every granted source owned by `user_id`."""
        cutoff = (now or _utc_now()).astimezone(timezone.utc)
        entries: list[dict[str, Any]] = []
        with self._lock:
            sources = self._conn.execute(
                """
                SELECT s.* FROM sources s
                INNER JOIN source_grants g
                    ON g.source_id = s.id AND g.user_id = s.user_id AND g.revoked_at IS NULL
                WHERE s.user_id = ?
                ORDER BY s.updated_at DESC
                """,
                (user_id,),
            ).fetchall()
            for src in sources:
                ext = self._conn.execute(
                    """
                    SELECT * FROM extractions
                    WHERE source_id = ? AND user_id = ?
                    ORDER BY captured_at DESC, rowid DESC
                    LIMIT 1
                    """,
                    (src["id"], user_id),
                ).fetchone()
                if ext is None or _parse_iso(ext["expires_at"]) <= cutoff:
                    continue
                span_rows = self._conn.execute(
                    "SELECT * FROM spans WHERE extraction_id = ? AND user_id = ? ORDER BY char_start ASC",
                    (ext["id"], user_id),
                ).fetchall()
                entries.append(
                    {
                        "source": self._serialize_source(src, granted=True),
                        "extraction_id": ext["id"],
                        "extraction_text": ext["extraction_text"],
                        "captured_at": ext["captured_at"],
                        "expires_at": ext["expires_at"],
                        "spans": [
                            {
                                "id": s["id"],
                                "text": s["text"],
                                "char_start": int(s["char_start"]),
                                "char_end": int(s["char_end"]),
                                "bbox": json.loads(s["bbox"]) if s["bbox"] else None,
                                "ocr_confidence": s["ocr_confidence"],
                            }
                            for s in span_rows
                        ],
                    }
                )
        return entries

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
        """Phase 2 safe read-only file/Office importer (in-memory only, zero disk writes)."""
        from backend.qa import build_line_spans

        current = (now or _utc_now()).astimezone(timezone.utc)
        ts = _iso(current)
        ext_id = external_id or f"file:{uuid.uuid4()}"
        spans = build_line_spans(content)
        retention_days = self.get_retention_policy(user_id)["retention_days"]
        expires_dt = current + timedelta(days=retention_days)
        source_id = str(uuid.uuid4())
        extraction_id = str(uuid.uuid4())
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sources (
                    id, user_id, external_id, kind, title, app_name, window_id,
                    approved_rect, created_at, updated_at
                ) VALUES (?, ?, ?, 'desktop_file', ?, ?, NULL, NULL, ?, ?)
                """,
                (source_id, user_id, ext_id, filename, engine, ts, ts),
            )
            self._conn.execute(
                """
                INSERT INTO source_grants (id, user_id, source_id, approved_rect, granted_at, revoked_at)
                VALUES (?, ?, ?, NULL, ?, NULL)
                """,
                (str(uuid.uuid4()), user_id, source_id, ts),
            )
            self._conn.execute(
                """
                INSERT INTO extractions (
                    id, user_id, source_id, extraction_text, ocr_engine,
                    avg_confidence, captured_bounds, captured_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                (extraction_id, user_id, source_id, content, engine, ts, _iso(expires_dt)),
            )
            stored_spans: list[dict[str, Any]] = []
            for sp in spans:
                sid = str(uuid.uuid4())
                self._conn.execute(
                    """
                    INSERT INTO spans (id, user_id, extraction_id, text, char_start, char_end, bbox, ocr_confidence)
                    VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)
                    """,
                    (sid, user_id, extraction_id, sp["text"], sp["char_start"], sp["char_end"]),
                )
                stored_spans.append({"id": sid, **sp})
            self._insert_audit(
                user_id=user_id,
                source_id=source_id,
                source_ref=source_id,
                event_type="source_synced",
                captured_bounds=None,
                metadata={"kind": "desktop_file", "granted": True, "imported": True, "engine": engine},
                timestamp=ts,
            )
            self._insert_audit(
                user_id=user_id,
                source_id=source_id,
                source_ref=source_id,
                event_type="extraction_stored",
                captured_bounds=None,
                metadata={"extraction_id": extraction_id, "span_count": len(stored_spans)},
                timestamp=ts,
            )
            self._conn.commit()
        return {
            "id": extraction_id,
            "source_id": source_id,
            "extraction_text": content,
            "untrusted_envelope": wrap_untrusted_content(content, source_id=source_id, kind="desktop_file"),
            "ocr_engine": engine,
            "avg_confidence": None,
            "captured_bounds": None,
            "captured_at": ts,
            "expires_at": _iso(expires_dt),
            "spans": stored_spans,
        }

    def get_source_detail(self, user_id: str, source_id: str) -> dict[str, Any] | None:
        with self._lock:
            source = self._conn.execute(
                "SELECT * FROM sources WHERE id = ? AND user_id = ?",
                (source_id, user_id),
            ).fetchone()
            if source is None:
                return None

            active_grant = self._conn.execute(
                "SELECT id FROM source_grants WHERE source_id = ? AND user_id = ? AND revoked_at IS NULL",
                (source_id, user_id),
            ).fetchone()

            ext = self._conn.execute(
                """
                SELECT * FROM extractions
                WHERE source_id = ? AND user_id = ?
                ORDER BY captured_at DESC, rowid DESC
                LIMIT 1
                """,
                (source_id, user_id),
            ).fetchone()

            latest_extraction = None
            if ext is not None:
                span_rows = self._conn.execute(
                    "SELECT * FROM spans WHERE extraction_id = ? AND user_id = ? ORDER BY char_start ASC",
                    (ext["id"], user_id),
                ).fetchall()
                latest_extraction = {
                    "id": ext["id"],
                    "source_id": ext["source_id"],
                    "extraction_text": ext["extraction_text"],
                    "untrusted_envelope": wrap_untrusted_content(
                        ext["extraction_text"], source_id=source_id, kind=source["kind"]
                    ),
                    "ocr_engine": ext["ocr_engine"],
                    "avg_confidence": ext["avg_confidence"],
                    "captured_bounds": json.loads(ext["captured_bounds"]) if ext["captured_bounds"] else None,
                    "captured_at": ext["captured_at"],
                    "expires_at": ext["expires_at"],
                    "spans": [
                        {
                            "id": s["id"],
                            "text": s["text"],
                            "char_start": int(s["char_start"]),
                            "char_end": int(s["char_end"]),
                            "bbox": json.loads(s["bbox"]) if s["bbox"] else None,
                            "ocr_confidence": s["ocr_confidence"],
                        }
                        for s in span_rows
                    ],
                }

            return {
                "source": self._serialize_source(source, granted=active_grant is not None),
                "latest_extraction": latest_extraction,
            }

    def delete_source(self, user_id: str, source_id: str, now: datetime | None = None) -> bool:
        """Hard-delete a source and CASCADE delete grants, extractions, and spans (D4)."""
        ts = _iso(now or _utc_now())
        with self._lock:
            existing = self._conn.execute(
                "SELECT id FROM sources WHERE id = ? AND user_id = ?",
                (source_id, user_id),
            ).fetchone()
            if existing is None:
                return False

            self._conn.execute("DELETE FROM sources WHERE id = ? AND user_id = ?", (source_id, user_id))
            self._insert_audit(
                user_id=user_id,
                source_id=None,
                source_ref=source_id,
                event_type="source_deleted",
                captured_bounds=None,
                metadata={"hard_delete": True},
                timestamp=ts,
            )
            self._conn.commit()
            log_security_event("source_deleted", user_id=user_id, source_id=source_id, hard_delete=True)
            return True

    def purge_account(self, user_id: str) -> dict[str, int]:
        """Hard-delete ALL data belonging to a user (account deletion purge, Item 6)."""
        with self._lock:
            sources_deleted = self._conn.execute("DELETE FROM sources WHERE user_id = ?", (user_id,)).rowcount
            audits_deleted = self._conn.execute("DELETE FROM audit_events WHERE user_id = ?", (user_id,)).rowcount
            tokens_deleted = self._conn.execute("DELETE FROM refresh_tokens WHERE user_id = ?", (user_id,)).rowcount
            policies_deleted = self._conn.execute(
                "DELETE FROM user_retention_policies WHERE user_id = ?",
                (user_id,),
            ).rowcount
            self._conn.commit()
            log_security_event(
                "account_purged",
                user_id=user_id,
                sources_deleted=sources_deleted,
                audits_deleted=audits_deleted,
                tokens_deleted=tokens_deleted,
            )
            return {
                "sources_deleted": sources_deleted,
                "audits_deleted": audits_deleted,
                "tokens_deleted": tokens_deleted,
                "policies_deleted": policies_deleted,
            }

    def purge_expired_extractions(self, now: datetime | None = None) -> int:
        cutoff = (now or _utc_now()).astimezone(timezone.utc)
        ts = _iso(cutoff)
        with self._lock:
            rows = self._conn.execute("SELECT id, user_id, source_id, expires_at FROM extractions").fetchall()
            expired = [r for r in rows if _parse_iso(r["expires_at"]) <= cutoff]
            for row in expired:
                self._conn.execute(
                    "DELETE FROM extractions WHERE id = ? AND user_id = ?",
                    (row["id"], row["user_id"]),
                )
                self._insert_audit(
                    user_id=row["user_id"],
                    source_id=row["source_id"],
                    source_ref=row["source_id"],
                    event_type="retention_purge",
                    captured_bounds=None,
                    metadata={"extraction_id": row["id"], "expired_at": row["expires_at"]},
                    timestamp=ts,
                )
            self._conn.commit()
            return len(expired)

    def purge_expired_audit_events(self, now: datetime | None = None) -> int:
        """Hard-delete audit_events older than each user's audit_retention_days (default 365)."""
        cutoff = (now or _utc_now()).astimezone(timezone.utc)
        with self._lock:
            policies = {
                r["user_id"]: int(r["audit_retention_days"])
                for r in self._conn.execute("SELECT user_id, audit_retention_days FROM user_retention_policies").fetchall()
            }
            rows = self._conn.execute("SELECT id, user_id, timestamp FROM audit_events").fetchall()
            deleted = 0
            for row in rows:
                days = policies.get(row["user_id"], 365)
                if _parse_iso(row["timestamp"]) <= cutoff - timedelta(days=days):
                    self._conn.execute("DELETE FROM audit_events WHERE id = ?", (row["id"],))
                    deleted += 1
            self._conn.commit()
            return deleted

    def list_audit_events(self, user_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_events WHERE user_id = ? ORDER BY timestamp DESC, rowid DESC",
                (user_id,),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "source_id": r["source_id"],
                    "source_ref": r["source_ref"],
                    "event_type": r["event_type"],
                    "captured_bounds": json.loads(r["captured_bounds"]) if r["captured_bounds"] else None,
                    "metadata": json.loads(r["metadata"]),
                    "timestamp": r["timestamp"],
                }
                for r in rows
            ]

    def _insert_audit(
        self,
        *,
        user_id: str,
        source_id: str | None,
        source_ref: str,
        event_type: str,
        captured_bounds: dict[str, Any] | None,
        metadata: dict[str, Any],
        timestamp: str,
    ) -> None:
        # Item 8: enforce UUID-only source_ref — never titles, URLs, or text content.
        if not _UUID_RE.match(source_ref):
            raise ValueError("audit_events.source_ref must be a UUID with no content or titles")
        self._conn.execute(
            """
            INSERT INTO audit_events (id, user_id, source_id, source_ref, event_type, captured_bounds, metadata, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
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
    def _serialize_source(row: sqlite3.Row, *, granted: bool) -> dict[str, Any]:
        return {
            "id": row["id"],
            "external_id": row["external_id"],
            "kind": row["kind"],
            "title": row["title"],
            "app_name": row["app_name"],
            "window_id": row["window_id"],
            "approved_rect": json.loads(row["approved_rect"]) if row["approved_rect"] else None,
            "granted": granted,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
