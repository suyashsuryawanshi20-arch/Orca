-- ORCA Phase 1.5b PostgreSQL Schema with Row-Level Security (RLS)
-- Enforces C12 (sources as authorization unit), C1b (audit_events), D4 (hard delete cascade & retention),
-- 365-day audit purge, account-deletion purge, and device-bound refresh tokens.
--
-- IMPORTANT (C1b client-attested audit):
-- `audit_events.captured_bounds` is CLIENT-ATTESTED. The backend verifies that the
-- reported rectangle fits inside `approved_rect`, but cannot cryptographically prove
-- from the server side which OS pixels were read on the user's device. That boundary
-- is enforced solely by the window-level OS API in `companion/src-tauri/src/capture_window.rs`
-- and the T5 CI grep gate allow-list.
--
-- Connection middleware MUST run: SET LOCAL app.current_user_id = '<authenticated_user_id>';

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Per-user retention policy (D4: user-configurable, default 30 days; audit default 365 days)
CREATE TABLE user_retention_policies (
    user_id              TEXT PRIMARY KEY CHECK (btrim(user_id) <> ''),
    retention_days       INTEGER NOT NULL DEFAULT 30 CHECK (retention_days BETWEEN 1 AND 3650),
    audit_retention_days INTEGER NOT NULL DEFAULT 365 CHECK (audit_retention_days BETWEEN 30 AND 3650),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Device-bound, revocable, rotated refresh tokens (only SHA-256 hash stored; never plaintext)
CREATE TABLE refresh_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    device_id       TEXT NOT NULL,
    family_id       UUID NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE,
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ,
    replaced_by_id  UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    CHECK (expires_at > issued_at)
);

CREATE INDEX idx_refresh_tokens_user_device
    ON refresh_tokens (user_id, device_id)
    WHERE revoked_at IS NULL;

-- Authorization unit (C12)
CREATE TABLE sources (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    external_id     TEXT NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('browser_tab', 'desktop_window', 'desktop_file')),
    title           TEXT NOT NULL,
    app_name        TEXT,
    window_id       TEXT,
    approved_rect   JSONB, -- {"x": int, "y": int, "width": int, "height": int}
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, external_id),
    CHECK (
        kind <> 'desktop_window'
        OR (window_id IS NOT NULL AND approved_rect IS NOT NULL)
    )
);

-- Explicit, revocable per-source / per-window grants (Deliverable 3)
CREATE TABLE source_grants (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    source_id       UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    approved_rect   JSONB,
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
);

CREATE UNIQUE INDEX idx_active_source_grant
    ON source_grants (user_id, source_id)
    WHERE revoked_at IS NULL;

-- Extracted text only (D2: raw frame pixels never leave device / never stored)
CREATE TABLE extractions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    source_id       UUID NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    extraction_text TEXT NOT NULL,
    ocr_engine      TEXT,
    avg_confidence  REAL CHECK (avg_confidence IS NULL OR (avg_confidence >= 0.0 AND avg_confidence <= 1.0)),
    captured_bounds JSONB,
    captured_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    CHECK (expires_at > captured_at)
);

CREATE INDEX idx_extractions_user_expires
    ON extractions (user_id, expires_at);

-- Span-level offsets (T6: extraction_text[char_start:char_end] == text)
CREATE TABLE spans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    extraction_id   UUID NOT NULL REFERENCES extractions(id) ON DELETE CASCADE,
    text            TEXT NOT NULL,
    char_start      INTEGER NOT NULL CHECK (char_start >= 0),
    char_end        INTEGER NOT NULL CHECK (char_end >= char_start),
    bbox            JSONB, -- {"x": num, "y": num, "width": num, "height": num}
    ocr_confidence  REAL CHECK (ocr_confidence IS NULL OR (ocr_confidence >= 0.0 AND ocr_confidence <= 1.0)),
    CHECK (char_length(text) = (char_end - char_start))
);

CREATE INDEX idx_spans_extraction
    ON spans (user_id, extraction_id, char_start);

-- Content-free, CLIENT-ATTESTED audit log (C1b).
-- `source_ref` is strictly constrained to UUID format: NEVER titles, URLs, or text content.
-- `source_id` uses ON DELETE SET NULL so hard-deleting a source removes all derived content
-- while preserving accountability for up to 365 days (or until account deletion).
CREATE TABLE audit_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         TEXT NOT NULL CHECK (btrim(user_id) <> ''),
    source_id       UUID REFERENCES sources(id) ON DELETE SET NULL,
    source_ref      TEXT NOT NULL CHECK (source_ref ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'),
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
    captured_bounds JSONB,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_events_user_time
    ON audit_events (user_id, timestamp DESC);

-- ============================================================================
-- Row-Level Security (RLS) keyed on user_id (Deliverable 7)
-- Uses NULLIF(..., '') so BOTH never-set (NULL) and post-reset ('') fail closed to 0 rows.
-- ============================================================================

ALTER TABLE user_retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_retention_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY retention_isolation ON user_retention_policies
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY refresh_tokens_isolation ON refresh_tokens
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE sources FORCE ROW LEVEL SECURITY;
CREATE POLICY sources_isolation ON sources
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE source_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE source_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY source_grants_isolation ON source_grants
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE extractions ENABLE ROW LEVEL SECURITY;
ALTER TABLE extractions FORCE ROW LEVEL SECURITY;
CREATE POLICY extractions_isolation ON extractions
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE spans ENABLE ROW LEVEL SECURITY;
ALTER TABLE spans FORCE ROW LEVEL SECURITY;
CREATE POLICY spans_isolation ON spans
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_events_isolation ON audit_events
    USING (user_id = NULLIF(current_setting('app.current_user_id', true), ''))
    WITH CHECK (user_id = NULLIF(current_setting('app.current_user_id', true), ''));

-- Retention helper: D4 hard delete cascade of expired extractions + spans
CREATE OR REPLACE FUNCTION purge_expired_extractions(p_now TIMESTAMPTZ DEFAULT NOW())
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    WITH deleted AS (
        DELETE FROM extractions
        WHERE expires_at <= p_now
        RETURNING user_id, source_id
    ), logged AS (
        INSERT INTO audit_events (user_id, source_id, source_ref, event_type, timestamp)
        SELECT user_id, source_id, source_id::text, 'retention_purge', p_now
        FROM deleted
        WHERE source_id IS NOT NULL
    )
    SELECT COUNT(*) INTO deleted_count FROM deleted;

    RETURN deleted_count;
END;
$$;

-- Retention helper: 365-day default audit event purge (per user audit_retention_days)
CREATE OR REPLACE FUNCTION purge_expired_audit_events(p_now TIMESTAMPTZ DEFAULT NOW())
RETURNS INTEGER
LANGUAGE plpgsql
AS $$
DECLARE
    deleted_count INTEGER;
BEGIN
    WITH deleted AS (
        DELETE FROM audit_events a
        USING (
            SELECT a2.id
            FROM audit_events a2
            LEFT JOIN user_retention_policies p ON p.user_id = a2.user_id
            WHERE a2.timestamp <= p_now - make_interval(days => COALESCE(p.audit_retention_days, 365))
        ) expired
        WHERE a.id = expired.id
        RETURNING a.id
    )
    SELECT COUNT(*) INTO deleted_count FROM deleted;

    RETURN deleted_count;
END;
$$;

-- Account deletion helper: hard-delete all user data across every table
CREATE OR REPLACE FUNCTION purge_account(p_user_id TEXT)
RETURNS VOID
LANGUAGE plpgsql
AS $$
BEGIN
    DELETE FROM sources WHERE user_id = p_user_id; -- cascades source_grants, extractions, spans
    DELETE FROM audit_events WHERE user_id = p_user_id;
    DELETE FROM refresh_tokens WHERE user_id = p_user_id;
    DELETE FROM user_retention_policies WHERE user_id = p_user_id;
END;
$$;

-- ============================================================================
-- Non-superuser, non-owner, NOBYPASSRLS application role.
-- Even FORCE ROW LEVEL SECURITY does NOT restrict Postgres superusers; the
-- deployed API MUST connect as a separate LOGIN role that is a member of
-- `orca_app` (e.g. CREATE ROLE orca_api LOGIN PASSWORD '<from-secret-mgr>'
-- NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; GRANT orca_app TO orca_api;),
-- never as `orca_admin`. Backend startup asserts `rolsuper = false AND rolbypassrls = false`.
--
-- Retention user-list helper: narrow SECURITY DEFINER returning user_id strings ONLY
-- (no content, no titles). Lets the scheduled retention job loop per user with bound
-- `set_config('app.current_user_id', %s, true)` without granting BYPASSRLS.
CREATE OR REPLACE FUNCTION list_retention_user_ids()
RETURNS TABLE (user_id TEXT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT DISTINCT s.user_id FROM sources s
    UNION
    SELECT DISTINCT a.user_id FROM audit_events a
    UNION
    SELECT DISTINCT p.user_id FROM user_retention_policies p;
$$;

-- Narrow SECURITY DEFINER helper so `/v1/auth/refresh` (which has no active Bearer JWT)
-- can resolve the owning `user_id` from a SHA-256 token hash before entering RLS scope.
CREATE OR REPLACE FUNCTION lookup_refresh_token_owner(p_token_hash TEXT)
RETURNS TEXT
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT user_id FROM refresh_tokens WHERE token_hash = p_token_hash LIMIT 1;
$$;

-- Retention strategy (no BYPASSRLS, no weakened RLS policies):
-- Scheduled retention jobs call `list_retention_user_ids()`, then in a separate
-- transaction per user set `app.current_user_id` with bound
-- `set_config('app.current_user_id', %s, true)` and run
-- `purge_expired_extractions(p_now)` and `purge_expired_audit_events(p_now)`.
--
-- Note: Do NOT add `GRANT orca_app TO CURRENT_USER;` here; grant membership
-- explicitly in CI / deployment provisioning only (never implicitly in migrations).
-- ============================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'orca_app') THEN
        CREATE ROLE orca_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END;
$$;

GRANT USAGE ON SCHEMA public TO orca_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    user_retention_policies,
    refresh_tokens,
    sources,
    source_grants,
    extractions,
    spans,
    audit_events
TO orca_app;
REVOKE ALL ON FUNCTION list_retention_user_ids() FROM PUBLIC;
REVOKE ALL ON FUNCTION lookup_refresh_token_owner(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION list_retention_user_ids() TO orca_app;
GRANT EXECUTE ON FUNCTION lookup_refresh_token_owner(TEXT) TO orca_app;
GRANT EXECUTE ON FUNCTION purge_expired_extractions(TIMESTAMPTZ) TO orca_app;
GRANT EXECUTE ON FUNCTION purge_expired_audit_events(TIMESTAMPTZ) TO orca_app;
GRANT EXECUTE ON FUNCTION purge_account(TEXT) TO orca_app;
