"""ORCA Phase 1.5b FastAPI app factory (no module-level `app = create_app()`).

Run with: `uvicorn backend.app:create_app --factory`
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import pathlib
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Callable

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse

from backend.auth import (
    ACCESS_TOKEN_TTL_SECONDS,
    DeviceFlowStore,
    SlidingWindowRateLimiter,
    get_auth_secret,
    get_current_claims,
    get_current_user_id,
    issue_access_token,
)
from backend.models import (
    AccountDeleteRequest,
    AskRequest,
    AskResponse,
    AuditEventResponse,
    DeviceCodeRequest,
    DeviceCodeResponse,
    DeviceLookupResponse,
    DeviceTokenRequest,
    DeviceTokenResponse,
    DeviceVerifyRequest,
    ExtractionResponse,
    ExtractRequest,
    ImportFileRequest,
    ImportOfficeRequest,
    LocalSessionRequest,
    LocalSessionResponse,
    RefreshTokenRequest,
    RetentionPolicyRequest,
    RetentionPolicyResponse,
    RevokeTokenRequest,
    SourceDetailResponse,
    SourceResponse,
    SourceSyncItem,
    SourcesSyncRequest,
)
from backend.office_parser import OfficeParseError, parse_office_bytes
from backend.patterns import extract_claims_and_patterns
from backend.qa import answer_from_corpus, build_line_spans
from backend.repository import (
    BoundsViolationError,
    DesktopFileNotImplementedError,
    GrantRevokedError,
    InvalidRefreshTokenError,
    OrcaRepository,
)
from backend.security import assert_postgres_rls_role

_ALLOWED_TEXT_EXTENSIONS = frozenset({".txt", ".md", ".csv", ".json", ".log"})


def create_repository_from_env() -> tuple[Any, bool]:
    """Explicit environment-based repository factory (fail-closed for Postgres)."""
    backend_kind = os.environ.get("ORCA_DB_BACKEND", "sqlite").strip().lower()
    if backend_kind == "sqlite":
        return OrcaRepository(os.environ.get("ORCA_DB_PATH", ":memory:")), True
    if backend_kind == "postgres":
        from backend.pg_repository import PostgresOrcaRepository, build_psycopg_conn_factory

        dsn = os.environ.get("ORCA_POSTGRES_DSN", "")
        pg_repo = PostgresOrcaRepository(build_psycopg_conn_factory(dsn))
        return pg_repo, True
    raise RuntimeError(f"Unsupported ORCA_DB_BACKEND '{backend_kind}'. Expected 'sqlite' or 'postgres'.")


def create_app(
    repo: Any | None = None,
    auth_secret: str | None = None,
    device_store: DeviceFlowStore | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    postgres_conn_factory: Callable[[], Any] | None = None,
    local_login_enabled: bool | None = None,
) -> FastAPI:
    if repo is None:
        db_instance, owns_repo = create_repository_from_env()
    else:
        db_instance, owns_repo = repo, False
    allow_local_login = (
        local_login_enabled
        if local_login_enabled is not None
        else os.environ.get("ORCA_ENABLE_LOCAL_LOGIN") == "1"
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Fail fast on Postgres deployments if the role is superuser, has BYPASSRLS, or owns `sources`.
        if postgres_conn_factory is not None:
            pg_conn = postgres_conn_factory()
            try:
                assert_postgres_rls_role(pg_conn)
            finally:
                pg_conn.close()
        elif hasattr(db_instance, "verify_startup_role"):
            db_instance.verify_startup_role()
        try:
            yield
        finally:
            if owns_repo:
                db_instance.close()

    app = FastAPI(title="ORCA Phase 1.5b Backend", version="0.1.5b", lifespan=lifespan)
    app.state.repo = db_instance
    app.state.auth_secret = auth_secret if auth_secret is not None else os.environ.get("ORCA_AUTH_SECRET", "")
    app.state.device_store = device_store or DeviceFlowStore()
    app.state.rate_limiter = rate_limiter or SlidingWindowRateLimiter(max_requests=20, window_seconds=60.0)
    app.state.local_login_enabled = allow_local_login

    def get_repo() -> OrcaRepository:
        return app.state.repo

    def get_device_store() -> DeviceFlowStore:
        return app.state.device_store

    def get_rate_limiter() -> SlidingWindowRateLimiter:
        return app.state.rate_limiter

    # Global response hardening headers (no wildcard CORS, no sniffing, no framing, no caching).
    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Callable[[Request], Any]) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        if os.environ.get("ORCA_ENABLE_HSTS") == "1":
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz(db: OrcaRepository = Depends(get_repo)) -> dict[str, object]:
        # Lightweight DB probe; exposes zero user data or secrets.
        db.get_retention_policy("__readyz_probe__")
        return {"status": "ready", "mode": "read_only"}

    @app.post("/v1/auth/session", response_model=LocalSessionResponse)
    def create_local_session(
        payload: LocalSessionRequest,
        request: Request,
        secret: str = Depends(get_auth_secret),
        db: OrcaRepository = Depends(get_repo),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    ) -> dict[str, object]:
        """Local/demo sign-in (fails closed 403 unless ORCA_ENABLE_LOCAL_LOGIN=1)."""
        if not app.state.local_login_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Local sign-in is disabled; use OIDC / RFC 8628 device flow",
            )
        ip = request.client.host if request.client else "unknown"
        if not limiter.allow(f"local_session:{ip}"):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        normalized = payload.email.strip().lower()
        user_id = "usr_" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
        access_token = issue_access_token(user_id=user_id, secret=secret, device_id=payload.device_id)
        refresh_token = db.create_refresh_token(user_id=user_id, device_id=payload.device_id)
        return {
            "user_id": user_id,
            "display_name": payload.display_name.strip(),
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "device_id": payload.device_id,
        }

    @app.post("/v1/auth/device/code", response_model=DeviceCodeResponse)
    def device_start(
        payload: DeviceCodeRequest,
        request: Request,
        store: DeviceFlowStore = Depends(get_device_store),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    ) -> dict[str, object]:
        client_key = f"device_code:{request.client.host if request.client else 'unknown'}"
        if not limiter.allow(client_key):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        base = str(request.base_url).rstrip("/")
        return store.start(verification_uri=f"{base}/v1/auth/device/verify", device_id=payload.device_id)

    def _ts_iso(epoch_seconds: float) -> str:
        return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    @app.get("/v1/auth/device/lookup", response_model=DeviceLookupResponse)
    def device_lookup(
        request: Request,
        user_code: str = Query(..., min_length=9, max_length=9),
        user_id: str = Depends(get_current_user_id),
        store: DeviceFlowStore = Depends(get_device_store),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    ) -> dict[str, object]:
        ip = request.client.host if request.client else "unknown"
        if not limiter.allow(f"device_lookup:{user_id}:{ip}"):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        info = store.lookup(user_code=user_code)
        if info is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid or expired user_code")
        return {
            "user_code": info["user_code"],
            "device_id": info["device_id"],
            "created_at": _ts_iso(float(info["created_at"])),
            "expires_at": _ts_iso(float(info["expires_at"])),
        }

    @app.post("/v1/auth/device/verify")
    def device_verify(
        payload: DeviceVerifyRequest,
        request: Request,
        user_id: str = Depends(get_current_user_id),
        store: DeviceFlowStore = Depends(get_device_store),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    ) -> dict[str, object]:
        ip = request.client.host if request.client else "unknown"
        if not limiter.allow(f"device_verify:{user_id}:{ip}"):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        if payload.approve and not payload.confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit confirmation required to approve a device code",
            )
        ok = store.decide(user_code=payload.user_code, user_id=user_id, approve=payload.approve)
        if not ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired user_code")
        return {"status": "approved" if payload.approve else "denied"}

    @app.post("/v1/auth/device/token", response_model=DeviceTokenResponse)
    def device_token(
        payload: DeviceTokenRequest,
        request: Request,
        secret: str = Depends(get_auth_secret),
        store: DeviceFlowStore = Depends(get_device_store),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        client_key = f"device_token:{request.client.host if request.client else 'unknown'}"
        if not limiter.allow(client_key):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        user_id, device_id = store.exchange(device_code=payload.device_code)
        access_token = issue_access_token(user_id=user_id, secret=secret, device_id=device_id)
        refresh_token = db.create_refresh_token(user_id=user_id, device_id=device_id)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "device_id": device_id,
        }

    @app.post("/v1/auth/refresh", response_model=DeviceTokenResponse)
    def refresh_access_token(
        payload: RefreshTokenRequest,
        secret: str = Depends(get_auth_secret),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        try:
            user_id, new_refresh = db.rotate_refresh_token(
                raw_token=payload.refresh_token,
                device_id=payload.device_id,
            )
        except InvalidRefreshTokenError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
        access_token = issue_access_token(user_id=user_id, secret=secret, device_id=payload.device_id)
        return {
            "access_token": access_token,
            "refresh_token": new_refresh,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "device_id": payload.device_id,
        }

    @app.post("/v1/auth/revoke")
    def revoke_token(
        payload: RevokeTokenRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        revoked = db.revoke_refresh_token(raw_token=payload.refresh_token, user_id=user_id)
        return {"revoked": revoked}

    @app.post("/v1/sources/sync", response_model=list[SourceResponse])
    def sync_sources(
        payload: SourcesSyncRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> list[dict[str, object]]:
        return db.sync_sources(user_id=user_id, items=payload.sources)

    @app.post("/v1/sources/{source_id}/extract", response_model=ExtractionResponse)
    def extract_source(
        source_id: str,
        payload: ExtractRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        try:
            result = db.store_extraction(user_id=user_id, source_id=source_id, payload=payload)
        except DesktopFileNotImplementedError as exc:
            raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail=str(exc)) from exc
        except GrantRevokedError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except BoundsViolationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")
        return result

    @app.get("/v1/sources", response_model=list[SourceResponse])
    def list_sources(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> list[dict[str, object]]:
        return db.list_sources(user_id=user_id)

    @app.get("/v1/sources/{source_id}", response_model=SourceDetailResponse)
    def get_source(
        source_id: str,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        detail = db.get_source_detail(user_id=user_id, source_id=source_id)
        if detail is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")
        return detail

    @app.delete("/v1/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_source(
        source_id: str,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> Response:
        deleted = db.delete_source(user_id=user_id, source_id=source_id)
        if not deleted:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @app.delete("/v1/account")
    def delete_account(
        _payload: AccountDeleteRequest,
        claims: dict[str, object] = Depends(get_current_claims),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, int]:
        # Step-up freshness check: token must have been issued within the last 5 minutes.
        iat = int(claims.get("iat", 0))
        if (time.time() - iat) > 300:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="STEP_UP_REQUIRED: re-authenticate within the last 5 minutes before deleting account",
            )
        return db.purge_account(user_id=str(claims["sub"]))

    @app.get("/v1/retention", response_model=RetentionPolicyResponse)
    def get_retention(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        return db.get_retention_policy(user_id=user_id)

    @app.put("/v1/retention", response_model=RetentionPolicyResponse)
    def update_retention(
        payload: RetentionPolicyRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        return db.set_retention_policy(
            user_id=user_id,
            retention_days=payload.retention_days,
            audit_retention_days=payload.audit_retention_days,
        )

    @app.post("/v1/sources/import-file", response_model=ExtractionResponse)
    def import_file_source(
        payload: ImportFileRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        ext = pathlib.Path(payload.filename).suffix.lower()
        if ext not in _ALLOWED_TEXT_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported file extension '{ext}'. Allowed: {sorted(_ALLOWED_TEXT_EXTENSIONS)}",
            )
        if "\x00" in payload.content:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Binary content (NUL bytes) rejected; plain text only",
            )
        return db.import_text_file(
            user_id=user_id,
            filename=pathlib.Path(payload.filename).name,
            content=payload.content,
            external_id=payload.external_id,
        )

    @app.post("/v1/sources/import-office", response_model=ExtractionResponse)
    def import_office_source(
        payload: ImportOfficeRequest,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        try:
            raw_bytes = base64.b64decode(payload.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid base64 payload",
            ) from exc
        try:
            parsed = parse_office_bytes(pathlib.Path(payload.filename).name, raw_bytes)
        except OfficeParseError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        return db.import_text_file(
            user_id=user_id,
            filename=pathlib.Path(payload.filename).name,
            content=parsed["text"],
            external_id=payload.external_id,
            engine=parsed["engine"],
        )

    @app.get("/v1/claims")
    def list_claims_and_patterns(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        corpus = db.list_active_corpus(user_id=user_id)
        return extract_claims_and_patterns(corpus)

    @app.post("/v1/ask", response_model=AskResponse)
    def ask_orca(
        payload: AskRequest,
        request: Request,
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
        limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
    ) -> dict[str, object]:
        ip = request.client.host if request.client else "unknown"
        if not limiter.allow(f"ask:{user_id}:{ip}"):
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
        corpus = db.list_active_corpus(user_id=user_id)
        return answer_from_corpus(
            question=payload.question,
            corpus_entries=corpus,
            max_citations=payload.max_citations,
        )

    @app.post("/v1/demo/seed")
    def seed_demo_fixtures(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> dict[str, object]:
        if not app.state.local_login_enabled:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Demo seed disabled in production")
        fixture_path = pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "sample_sources.json"
        raw_sources = json.loads(fixture_path.read_text(encoding="utf-8"))["sources"]
        loaded = 0
        for item in raw_sources:
            # Never load another user's fixture (S6 belongs to user_B!).
            if item.get("owner") and item["owner"] != user_id:
                continue
            sid = item["id"]
            kind = item["kind"]
            if kind == "desktop_file":
                db.import_text_file(
                    user_id=user_id,
                    filename="vendor-contract.txt",
                    content=item["text"],
                    external_id=sid,
                )
                loaded += 1
                continue
            sync_item = SourceSyncItem(
                external_id=sid,
                kind=kind,
                title=f"{item.get('app', kind)} — {sid}",
                app_name=item.get("app"),
                window_id=f"demo-hwnd-{sid}" if kind == "desktop_window" else None,
                approved_rect={"x": 0, "y": 0, "width": 1200, "height": 800} if kind == "desktop_window" else None,
                granted=True,
            )
            synced = db.sync_sources(user_id=user_id, items=[sync_item])[0]
            spans = build_line_spans(item["text"], ocr_confidence=item.get("ocr_confidence"))
            captured_at = datetime.fromisoformat(item["captured_at"].replace("Z", "+00:00")) if item.get("captured_at") else None
            db.store_extraction(
                user_id=user_id,
                source_id=synced["id"],
                payload=ExtractRequest(
                    extraction_text=item["text"],
                    spans=spans,
                    ocr_engine="demo_local_ocr" if kind == "desktop_window" else None,
                    captured_bounds={"x": 0, "y": 0, "width": 1200, "height": 800} if kind == "desktop_window" else None,
                    captured_at=captured_at,
                ),
            )
            loaded += 1
        return {"loaded": loaded}

    @app.get("/v1/audit", response_model=list[AuditEventResponse])
    def list_audit(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> list[dict[str, object]]:
        return db.list_audit_events(user_id=user_id)

    # Shared strict security headers (zero inline scripts/styles, zero framing, no referrer).
    strict_ui_headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }

    # Main user-facing ORCA Read-Only Workspace App served at `/`
    webapp_dir = pathlib.Path(__file__).resolve().parent.parent / "app"

    @app.get("/", include_in_schema=False)
    def webapp_index() -> FileResponse:
        return FileResponse(webapp_dir / "index.html", media_type="text/html", headers=strict_ui_headers)

    @app.get("/app/static/{asset_name}", include_in_schema=False)
    def webapp_static(asset_name: str) -> FileResponse:
        allowed_assets = {
            "app.js": "application/javascript",
            "styles.css": "text/css",
        }
        media_type = allowed_assets.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        return FileResponse(webapp_dir / "static" / asset_name, media_type=media_type, headers=strict_ui_headers)

    # Read-only ORCA Admin / Security Console served at `/console`
    console_dir = pathlib.Path(__file__).resolve().parent.parent / "console"

    @app.get("/console", include_in_schema=False)
    @app.get("/console/", include_in_schema=False)
    def console_index() -> FileResponse:
        return FileResponse(console_dir / "index.html", media_type="text/html", headers=strict_ui_headers)

    @app.get("/console/static/{asset_name}", include_in_schema=False)
    def console_static(asset_name: str) -> FileResponse:
        allowed_assets = {
            "app.js": "application/javascript",
            "styles.css": "text/css",
        }
        media_type = allowed_assets.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        return FileResponse(console_dir / "static" / asset_name, media_type=media_type, headers=strict_ui_headers)

    return app
