"""D4 retention jobs: 30-day extraction purge & 365-day audit purge."""

from __future__ import annotations

from datetime import datetime

from backend.repository import OrcaRepository
from backend.security import log_security_event


def run_retention_job(repo: OrcaRepository, now: datetime | None = None) -> int:
    """Purge all extractions whose `expires_at <= now` (cascades `spans`)."""
    deleted = repo.purge_expired_extractions(now=now)
    log_security_event("retention_job_completed", deleted_extractions=deleted)
    return deleted


def run_audit_retention_job(repo: OrcaRepository, now: datetime | None = None) -> int:
    """Purge content-free `audit_events` older than `audit_retention_days` (default 365)."""
    deleted = repo.purge_expired_audit_events(now=now)
    log_security_event("audit_retention_job_completed", deleted_audit_events=deleted)
    return deleted
