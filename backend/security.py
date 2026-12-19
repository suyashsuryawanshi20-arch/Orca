"""Security primitives for ORCA Phase 1.5 (C1b, C7, D2, no-content logging)."""

from __future__ import annotations

import html
import logging
import re
from typing import Any

logger = logging.getLogger("orca.security")

UNTRUSTED_TAG_OPEN = "<untrusted_content"
UNTRUSTED_TAG_CLOSE = "</untrusted_content>"

# Escapes any embedded delimiter tags (case-insensitive) so untrusted content
# such as webmail/Slack text (e.g. fixture S4) cannot break out of the envelope.
_DELIMITER_PATTERN = re.compile(r"</?\s*untrusted_content\b[^>]*>", re.IGNORECASE)


def escape_untrusted_delimiters(text: str) -> str:
    return _DELIMITER_PATTERN.sub(lambda m: html.escape(m.group(0), quote=True), text)


def wrap_untrusted_content(text: str, source_id: str, kind: str) -> str:
    """Wrap ALL source content identically in <untrusted_content> delimiters (C7).

    Raw `extraction_text` is kept intact in storage strictly for exact span offset
    integrity (T6: extraction_text[char_start:char_end] == span.text). Any boundary
    returning or forwarding source text for downstream reasoning MUST pass it
    through this function so desktop, file, and browser text are treated identically.
    """
    safe_id = html.escape(str(source_id), quote=True)
    safe_kind = html.escape(str(kind), quote=True)
    safe_body = escape_untrusted_delimiters(text)
    return f'<untrusted_content source_id="{safe_id}" kind="{safe_kind}">{safe_body}</untrusted_content>'


def is_bounds_within_rect(captured: dict[str, int | float], approved: dict[str, int | float]) -> bool:
    """Enforce C1b: captured_bounds must lie completely inside approved window rect."""
    required = ("x", "y", "width", "height")
    if any(k not in captured or k not in approved for k in required):
        return False
    cx, cy, cw, ch = float(captured["x"]), float(captured["y"]), float(captured["width"]), float(captured["height"])
    ax, ay, aw, ah = float(approved["x"]), float(approved["y"]), float(approved["width"]), float(approved["height"])
    if cw <= 0 or ch <= 0 or aw <= 0 or ah <= 0:
        return False
    return (
        cx >= ax
        and cy >= ay
        and (cx + cw) <= (ax + aw)
        and (cy + ch) <= (ay + ah)
    )


def log_security_event(event: str, **fields: Any) -> None:
    """Structured metadata-only logger. NEVER accepts extracted text, raw bytes, or secrets."""
    forbidden_keys = {
        "text", "extraction_text", "content", "raw_bytes", "screenshot", "image",
        "buffer", "body", "authorization", "token", "access_token", "refresh_token",
        "device_code", "user_code", "password", "secret", "api_key", "email",
        "title", "quote",
    }
    sanitized = {k: v for k, v in fields.items() if k.lower() not in forbidden_keys}
    logger.info("event=%s %s", event, " ".join(f"{k}={sanitized[k]!r}" for k in sorted(sanitized)))


def assert_postgres_rls_role(conn: Any) -> str:
    """Fail-fast startup check for Postgres deployments.

    Raises RuntimeError if the connected session role is a superuser, has
    BYPASSRLS, or owns the `sources` table — any of which would silently weaken
    or bypass FORCE ROW LEVEL SECURITY.
    """
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT current_user, r.rolsuper, r.rolbypassrls,
                   (SELECT c.relowner = r.oid FROM pg_class c WHERE c.relname = 'sources' LIMIT 1) AS owns_sources
            FROM pg_roles r
            WHERE r.rolname = current_user
            """
        )
        row = cur.fetchone()
    if row is None:
        raise RuntimeError("Could not inspect current PostgreSQL role for RLS enforcement")
    role_name, rolsuper, rolbypassrls, owns_sources = row
    if rolsuper or rolbypassrls or owns_sources:
        raise RuntimeError(
            f"Refusing to run with unsafe PostgreSQL role '{role_name}' "
            f"(rolsuper={rolsuper}, rolbypassrls={rolbypassrls}, owns_sources={owns_sources})"
        )
    return str(role_name)
