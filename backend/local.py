"""Single-process, loopback-only launcher for an initialized SQLite workspace."""

import argparse
import os
import re
import secrets
from pathlib import Path

import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import PlainTextResponse
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Receive, Scope, Send

ROOT = Path(__file__).resolve().parent


def local_app(api: ASGIApp, dist: Path) -> ASGIApp:
    # Keep the browser policy in sync with the production reverse proxy.
    nginx = (ROOT.parent / "frontend/nginx.conf").read_text(encoding="utf-8")
    match = re.search(r'add_header Content-Security-Policy "(.*?)" always;', nginx)
    if not match:
        raise RuntimeError("Missing browser security policy in frontend/nginx.conf")
    static = StaticFiles(directory=dist)

    async def dispatch(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].split("/")[1] == "api":
            await api(scope, receive, send)
            return
        path = scope["path"].removeprefix("/")
        asset = path.startswith(("assets/", "fonts/")) or path == "theme-init.js"
        if (
            scope["method"] not in {"GET", "HEAD"}
            or "\\" in path
            or ".." in path.split("/")
            or (not asset and "." in path and path != "index.html")
        ):
            await PlainTextResponse("Not found", status_code=404)(scope, receive, send)
            return

        async def with_headers(message):
            if message["type"] == "http.response.start":
                from starlette.datastructures import MutableHeaders

                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = match[1]
                headers["X-Frame-Options"] = "DENY"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
                headers["Cache-Control"] = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-store"
            await send(message)

        from starlette.exceptions import HTTPException

        try:
            await static({**scope, "path": "/" + (path if asset else "index.html")}, receive, with_headers)
        except HTTPException as exc:
            await PlainTextResponse("Not found", status_code=exc.status_code)(scope, receive, with_headers)

    return TrustedHostMiddleware(dispatch, allowed_hosts=["127.0.0.1", "localhost"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=Path, default=ROOT, help="Folder containing phishlab.db and var/")
    data = parser.parse_args().data_dir.resolve()
    db = data / "phishlab.db"
    if not db.is_file() or not db.stat().st_size:
        parser.error(f"Missing initialized database at {db}. See README.md: Windows localhost.")
    os.environ.update(
        APP_ENV="development",
        DATABASE_URL=f"sqlite:///{db.as_posix()}",
        ARTIFACT_DIR=str(data / "var/artifacts"),
        REPORT_DIR=str(data / "var/reports"),
        SECRET_KEY=secrets.token_urlsafe(48),
        BOOTSTRAP_ADMIN_ENABLED="false",
        TASK_ALWAYS_EAGER="true",
        ALLOWED_HOSTS="localhost,127.0.0.1",
        CORS_ORIGINS="",
        DOCS_ENABLED="false",
        COOKIE_SECURE="false",
        COOKIE_SAMESITE="strict",
        SESSION_COOKIE_NAME="phishlab_local_session",
        API_V1_PREFIX="/api/v1",
        RATE_LIMIT_ENABLED="true",
    )
    from app.main import app

    print("Open http://localhost:8765 after startup. Press Ctrl+C to stop.", flush=True)
    uvicorn.run(
        local_app(app, ROOT / "var/local-ui"),
        host="127.0.0.1",
        port=8765,
        proxy_headers=False,
        access_log=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
