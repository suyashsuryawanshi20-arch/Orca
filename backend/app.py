"""ORCA Phase 1.5b FastAPI app factory (no module-level `app = create_app()`).

Run with: `uvicorn backend.app:create_app --factory`
"""

from __future__ import annotations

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
    AuditEventResponse,
    DeviceCodeRequest,
    DeviceCodeResponse,
    DeviceLookupResponse,
    DeviceTokenRequest,
    DeviceTokenResponse,
    DeviceVerifyRequest,
    ExtractionResponse,
    ExtractRequest,
    RefreshTokenRequest,
    RetentionPolicyRequest,
    RetentionPolicyResponse,
    RevokeTokenRequest,
    SourceDetailResponse,
    SourceResponse,
    SourcesSyncRequest,
)
from backend.repository import (
    BoundsViolationError,
    DesktopFileNotImplementedError,
    GrantRevokedError,
    InvalidRefreshTokenError,
    OrcaRepository,
)
from backend.security import assert_postgres_rls_role


def create_app(
    repo: OrcaRepository | None = None,
    auth_secret: str | None = None,
    device_store: DeviceFlowStore | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    postgres_conn_factory: Callable[[], Any] | None = None,
) -> FastAPI:
    owns_repo = repo is None
    db_instance = repo if repo is not None else OrcaRepository(os.environ.get("ORCA_DB_PATH", ":memory:"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        # Fail fast on Postgres deployments if the role is superuser, has BYPASSRLS, or owns `sources`.
        if postgres_conn_factory is not None:
            pg_conn = postgres_conn_factory()
            try:
                assert_postgres_rls_role(pg_conn)
            finally:
                pg_conn.close()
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

    def get_repo() -> OrcaRepository:
        return app.state.repo

    def get_device_store() -> DeviceFlowStore:
        return app.state.device_store

    def get_rate_limiter() -> SlidingWindowRateLimiter:
        return app.state.rate_limiter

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

    @app.get("/v1/audit", response_model=list[AuditEventResponse])
    def list_audit(
        user_id: str = Depends(get_current_user_id),
        db: OrcaRepository = Depends(get_repo),
    ) -> list[dict[str, object]]:
        return db.list_audit_events(user_id=user_id)

    # Read-only ORCA Web Console (Option 1): ZERO capture APIs, strict CSP, no inline scripts/styles.
    console_dir = pathlib.Path(__file__).resolve().parent.parent / "console"
    console_headers = {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }

    @app.get("/console", include_in_schema=False)
    @app.get("/console/", include_in_schema=False)
    def console_index() -> FileResponse:
        return FileResponse(console_dir / "index.html", media_type="text/html", headers=console_headers)

    @app.get("/console/static/{asset_name}", include_in_schema=False)
    def console_static(asset_name: str) -> FileResponse:
        allowed_assets = {
            "app.js": "application/javascript",
            "styles.css": "text/css",
        }
        media_type = allowed_assets.get(asset_name)
        if media_type is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Asset not found")
        return FileResponse(console_dir / "static" / asset_name, media_type=media_type, headers=console_headers)

    return app
