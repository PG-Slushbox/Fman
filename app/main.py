"""FMan: FortiGate manager web app."""
from __future__ import annotations

import asyncio
import hashlib
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select

from . import __version__
from .api import router
from .config import settings
from .db import Device, SessionLocal, init_db
from .fortios.client import FortiOSError
from .services.devices import refresh_status
from .services.sync import check_drift

log = logging.getLogger("fman")
STATIC = Path(__file__).parent / "static"


async def drift_loop():
    """Every FMAN_DRIFT_INTERVAL_MIN minutes: refresh status and run the (checksum-first) drift check."""
    while True:
        await asyncio.sleep(max(1, settings.drift_interval_min) * 60)
        db = SessionLocal()
        try:
            for d in db.scalars(select(Device)).all():
                try:
                    await refresh_status(db, d)
                    if d.status == "online":
                        await check_drift(db, d)
                except (FortiOSError, OSError) as exc:
                    log.warning("scheduled check of %s failed: %s", d.name, exc)
        except Exception:  # noqa: BLE001
            log.exception("drift loop error")
        finally:
            db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    task = asyncio.create_task(drift_loop()) if settings.drift_interval_min > 0 else None
    yield
    if task:
        task.cancel()


app = FastAPI(title="FMan", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
app.include_router(router)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": __version__}


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'")
    return resp


def _asset_version() -> str:
    """Hash of the GUI files, so browsers fetch new CSS/JS after an upgrade."""
    h = hashlib.sha256()
    for f in sorted(STATIC.rglob("*")):
        if f.is_file():
            h.update(f.read_bytes())
    return h.hexdigest()[:12]


ASSET_VERSION = _asset_version()
INDEX_HTML = (STATIC / "index.html").read_text().replace(
    "/static/app.css", f"/static/app.css?v={ASSET_VERSION}").replace(
    "/static/js/app.js", f"/static/js/app.js?v={ASSET_VERSION}")


@app.middleware("http")
async def no_stale_assets(request, call_next):
    resp = await call_next(request)
    if request.url.path.startswith("/static/"):
        # Always revalidate (ETag), so an upgrade never leaves an old stylesheet or script in use.
        resp.headers["Cache-Control"] = "no-cache"
    return resp


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    return HTMLResponse(INDEX_HTML, headers={"Cache-Control": "no-store"})
