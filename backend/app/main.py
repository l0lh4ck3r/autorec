from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.db.database import Database
import logging

from app.api import intel, scans, ws
from app.db.repository import Repository
from app.security import (ALLOWED_HOSTS, ALLOWED_ORIGINS, CLIENT_HEADER, SESSION_COOKIE, api_token, authorized,
                          origin_allowed, session_value, token_matches)
from app.services import scan_service
from app.services.scheduler import scheduler_loop

DB_PATH = os.environ.get("AUTOREC_DB_PATH", "autorec.db")
SCREENSHOTS_DIR = os.environ.get("AUTOREC_OUTPUT_DIR", "output")


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.db = await Database(DB_PATH).connect()
    repo = Repository(app.state.db)
    await repo.mark_interrupted()
    scheduler = asyncio.create_task(scheduler_loop(repo))
    yield
    scheduler.cancel()
    with suppress(asyncio.CancelledError):
        await scheduler  # let it finish cancelling before the DB closes
    await scan_service.shutdown()  # same for running scans
    await app.state.db.close()


app = FastAPI(title="AutoRec API", version="2.0.0", lifespan=lifespan)


@app.middleware("http")
async def block_cross_site(request: Request, call_next):
    """Keeps other web pages out (see app/security.py). CORS alone isn't enough:
    a page can still *send* simple cross-site requests, it just can't read them."""
    if not origin_allowed(request.headers.get("origin")):
        return JSONResponse({"detail": "origin not allowed"}, status_code=403)
    if request.method not in ("GET", "HEAD", "OPTIONS") and CLIENT_HEADER not in request.headers:
        return JSONResponse({"detail": f"missing {CLIENT_HEADER} header"}, status_code=403)
    path = request.url.path
    if (path.startswith(("/api/", "/screenshots/", "/docs", "/redoc", "/openapi.json"))
            and path not in ("/api/health", "/api/login")
            and request.method != "OPTIONS" and not authorized(request.headers, request.cookies)):
        return JSONResponse({"detail": "API token required"}, status_code=401)
    return await call_next(request)


# Added after block_cross_site, so these run first: Host check, then CORS preflights.
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Authorization", CLIENT_HEADER],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

app.include_router(scans.router, prefix="/api")
app.include_router(intel.router, prefix="/api")

log = logging.getLogger("autorec.api")


@app.exception_handler(Exception)
async def unexpected_error(request: Request, exc: Exception):
    """Full traceback to the server log; the client gets a generic message in the
    same {detail} shape as every other error (no paths, SQL or secrets leak out)."""
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Something went wrong on the server. Check the backend log."}, status_code=500)
app.include_router(ws.router)

os.makedirs(SCREENSHOTS_DIR, exist_ok=True)
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".webp"}


@app.get("/screenshots/{path:path}")
async def screenshot(path: str):
    """Serves gowitness images only (<workspace>/screenshots/<file>). The output
    folder also holds raw tool output and downloaded JS that can contain secrets,
    so it is never served as a whole."""
    base = Path(SCREENSHOTS_DIR).resolve()
    try:
        file = (base / path).resolve()
    except (ValueError, OSError):  # e.g. a NUL byte in the path
        raise HTTPException(status_code=404) from None
    if (not file.is_relative_to(base) or file.suffix.lower() not in IMAGE_SUFFIXES
            or len(file.relative_to(base).parts) != 3 or file.parent.name != "screenshots"
            or not file.is_file()):
        raise HTTPException(status_code=404)
    return FileResponse(file)


@app.post("/api/login")
async def login(body: dict):
    """Swaps the API token for the dashboard's session cookie, which also covers
    what can't send a header: the WebSocket, screenshots and export links."""
    if not api_token():
        return {"token_required": False}
    if not token_matches(body.get("token")):
        raise HTTPException(status_code=401, detail="wrong API token")
    response = JSONResponse({"token_required": True})
    response.set_cookie(SESSION_COOKIE, session_value(api_token()), httponly=True, samesite="strict", path="/")
    return response


@app.get("/api/health")
async def health():
    return {"status": "ok"}
