"""Local launcher for the ORCA Read-Only App (Workspace `/` + Admin Console `/console`).

Run with:
    python run_local.py

Uses a local SQLite database (`orca_local.db`, gitignored) unless `ORCA_DB_PATH` is set,
and enables the friendly local sign-in screen (`ORCA_ENABLE_LOCAL_LOGIN=1`).
"""

from __future__ import annotations

import os
import secrets

import uvicorn

from backend.app import create_app
from backend.repository import OrcaRepository


def main() -> None:
    secret = os.environ.get("ORCA_AUTH_SECRET") or secrets.token_urlsafe(36)
    db_path = os.environ.get("ORCA_DB_PATH", "orca_local.db")
    host = os.environ.get("ORCA_HOST", "127.0.0.1")
    port = int(os.environ.get("ORCA_PORT", "8765"))
    repo = OrcaRepository(db_path=db_path)
    app = create_app(repo=repo, auth_secret=secret, local_login_enabled=True)
    print(f"ORCA Workspace running at http://{host}:{port}/", flush=True)
    print(f"ORCA Admin Console running at http://{host}:{port}/console", flush=True)
    print(f"Database: {db_path} (local demo sign-in enabled; read-only mode)", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
