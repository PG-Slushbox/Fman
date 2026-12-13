import logging
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from .config import settings
from .crypto import hash_password, verify_password
from .db import Base, SessionLocal, engine, get_db
from .fortios.rest import MANAGED_PATHS
from .models import (AuditLog, ConfigSnapshot, Device, DeviceGroup, GlobalObject, ObjectAssignment,
                     OnboardingJob, User)
from .services import onboarding, sync

log = logging.getLogger("fgtmgr")


def _wait_for_db(attempts: int = 30, delay: float = 2.0) -> None:
    """Retry the first connection so a slow Postgres start doesn't kill the app, and explain failures."""
    url = engine.url
    for i in range(1, attempts + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("select 1"))
            return
        except OperationalError as exc:
            reason = str(exc.orig).strip().splitlines()[0] if exc.orig else str(exc)
            log.warning("Database %s@%s:%s/%s not ready (%s/%s): %s", url.username, url.host, url.port,
                        url.database, i, attempts, reason)
            auth_failed = "password authentication failed" in reason
            if i == attempts or auth_failed:  # a wrong password won't fix itself; say so right away
                hint = ""
                if auth_failed:
                    hint = (" POSTGRES_PASSWORD does not match the one the database volume was created with. "
                            "Put the original back, or reset with `docker compose down -v` (deletes all data).")
                elif "resolve" in reason or "Name or service not known" in reason:
                    hint = (f" Host '{url.host}' not found: start the app with `docker compose up`, "
                            "which also starts the 'db' service, instead of running the app container alone.")
                raise RuntimeError(f"Could not connect to the database: {reason}.{hint}") from exc
            time.sleep(delay)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _wait_for_db()
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        if db.query(User).count() == 0:
            if not settings.admin_password:
                raise RuntimeError("Set FGTMGR_ADMIN_PASSWORD to create the first manager admin")
            db.add(User(username=settings.admin_user, password_hash=hash_password(settings.admin_password)))
            db.commit()
            log.warning("Created manager admin '%s' from FGTMGR_ADMIN_PASSWORD", settings.admin_user)
        else:
            u = db.query(User).filter_by(username=settings.admin_user).one_or_none()
            if settings.admin_password and (u is None or not verify_password(settings.admin_password, u.password_hash)):
                log.warning(
                    "FGTMGR_ADMIN_USER/FGTMGR_ADMIN_PASSWORD do not match the stored admin. They are only used on "
                    "the very first start. To reset: docker compose exec app python -m app.manage reset-password")
    yield


app = FastAPI(title="FortiGate Manager", lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret or secrets.token_urlsafe(32),
    same_site="strict",
    https_only=False,  # Secure flag is added per request by SecureCookieMiddleware below
    max_age=8 * 3600,
)


class SecureCookieMiddleware:
    """Adds `Secure` to the session cookie when FGTMGR_SECURE_COOKIES says so.

    In auto mode that is only for requests that came in over HTTPS, so a first start on plain
    http://<lan-ip>:8000 can log in, and the same install behind HTTPS gets Secure cookies.
    """

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        mode = settings.secure_cookies
        secure = mode == "true" or (mode == "auto" and scope.get("scheme") == "https")
        if not secure:
            return await self.app(scope, receive, send)

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = []
                for k, v in message.get("headers", []):
                    if k.lower() == b"set-cookie" and v.startswith(b"session=") and b"secure" not in v.lower():
                        v += b"; secure"
                    headers.append((k, v))
                message["headers"] = headers
            await send(message)

        return await self.app(scope, receive, send_wrapper)


app.add_middleware(SecureCookieMiddleware)
app.mount("/static", StaticFiles(directory="app/static"), name="static")
templates = Jinja2Templates(directory="app/templates")


class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
def _login_redirect(request: Request, exc: LoginRequired):
    return RedirectResponse("/login", status_code=303)


def current_user(request: Request) -> str:
    user = request.session.get("user")
    if not user:
        raise LoginRequired()
    return user


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    return templates.TemplateResponse(request, name, {"user": request.session.get("user"), **ctx})


# ---------------------------------------------------------------- auth
@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    return render(request, "login.html", error=None, cookie_warning=_cookie_warning(request))


def _cookie_warning(request: Request) -> str | None:
    """Secure cookies are never sent back over http://, so login would silently loop."""
    if settings.secure_cookies == "true" and request.url.scheme == "http":
        return ("This page was opened over http:// but FGTMGR_SECURE_COOKIES is true, so your browser "
                "will not keep the login. Use HTTPS, or set FGTMGR_SECURE_COOKIES=false in .env and run "
                "docker compose up -d.")
    return None


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    u = db.query(User).filter_by(username=username).one_or_none()
    if not u or not verify_password(password, u.password_hash):
        log.warning("Failed login for '%s'", username)
        return render(request, "login.html", error="Wrong username or password",
                      cookie_warning=_cookie_warning(request))
    request.session["user"] = u.username
    return RedirectResponse("/", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@app.get("/api/health")
def health():
    return JSONResponse({"ok": True})


# ---------------------------------------------------------------- devices
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    devices = db.query(Device).order_by(Device.name).all()
    return render(request, "dashboard.html", devices=devices)


@app.get("/devices/{device_id}", response_class=HTMLResponse)
def device_detail(device_id: int, request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    device = db.get(Device, device_id) or _404()
    return _device_action(request, db, device)


def _device_action(request, db, device, **extra):
    snaps = (db.query(ConfigSnapshot).filter_by(device_id=device.id)
             .order_by(ConfigSnapshot.taken_at.desc()).limit(20).all())
    audit = db.query(AuditLog).filter_by(device_id=device.id).order_by(AuditLog.at.desc()).limit(20).all()
    groups = db.query(DeviceGroup).order_by(DeviceGroup.name).all()
    ctx = dict(diffs=None, plan=None, error=None, paths=list(MANAGED_PATHS))
    ctx.update(extra)
    return render(request, "device.html", device=device, snaps=snaps, audit=audit, groups=groups, **ctx)


@app.post("/devices/{device_id}/drift", response_class=HTMLResponse)
def device_drift(device_id: int, request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    device = db.get(Device, device_id) or _404()
    try:
        diffs = sync.check_drift(db, device, actor=user)
    except Exception as exc:
        device.status = "unreachable"
        db.commit()
        return _device_action(request, db, device, error=str(exc))
    return _device_action(request, db, device, diffs=diffs)


@app.post("/devices/{device_id}/pull")
def device_pull(device_id: int, request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    device = db.get(Device, device_id) or _404()
    try:
        sync.pull_running(db, device, actor=user)
    except Exception as exc:
        return _device_action(request, db, device, error=str(exc))
    return RedirectResponse(f"/devices/{device_id}", status_code=303)


@app.post("/devices/{device_id}/push", response_class=HTMLResponse)
def device_push(device_id: int, request: Request, confirm: str = Form(""), delete_extra: str = Form(""),
                user: str = Depends(current_user), db: Session = Depends(get_db)):
    device = db.get(Device, device_id) or _404()
    try:
        ops = sync.push_stored(db, device, actor=user, delete_extra=bool(delete_extra), dry_run=not confirm)
    except Exception as exc:
        return _device_action(request, db, device, error=str(exc))
    return _device_action(request, db, device, plan=ops, applied=bool(confirm), delete_extra=bool(delete_extra))


@app.post("/devices/{device_id}/group")
def device_set_group(device_id: int, group_id: str = Form(""), user: str = Depends(current_user),
                     db: Session = Depends(get_db)):
    device = db.get(Device, device_id) or _404()
    device.group_id = int(group_id) if group_id else None
    db.add(AuditLog(actor=user, action="set-group", device_id=device.id, detail=group_id or "none"))
    db.commit()
    return RedirectResponse(f"/devices/{device_id}", status_code=303)


@app.get("/snapshots/{snap_id}")
def snapshot_download(snap_id: int, user: str = Depends(current_user), db: Session = Depends(get_db)):
    snap = db.get(ConfigSnapshot, snap_id) or _404()
    fname = f"{snap.device.name}-{snap.taken_at:%Y%m%d-%H%M%S}-{snap.reason}.conf"
    return PlainTextResponse(snap.backup_text, headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ---------------------------------------------------------------- onboarding wizard
@app.get("/onboard", response_class=HTMLResponse)
def onboard_form(request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    groups = db.query(DeviceGroup).order_by(DeviceGroup.name).all()
    return render(request, "onboard.html", groups=groups, default_trusthost=settings.trusthost)


@app.post("/onboard")
async def onboard_start(background: BackgroundTasks, request: Request,
                        mgmt_ip: str = Form(...), username: str = Form(...), password: str = Form(...),
                        ssh_port: int = Form(22), name: str = Form(""), group_id: str = Form(""),
                        trusthost: str = Form(""), user: str = Depends(current_user),
                        db: Session = Depends(get_db)):
    job = OnboardingJob(mgmt_ip=mgmt_ip.strip(), requested_name=name.strip())
    db.add(job)
    db.commit()
    background.add_task(onboarding.run_onboarding, job.id, mgmt_ip.strip(), ssh_port, username, password,
                        name.strip(), int(group_id) if group_id else None, trusthost.strip(), user)
    return RedirectResponse(f"/onboard/jobs/{job.id}", status_code=303)


@app.get("/onboard/jobs/{job_id}", response_class=HTMLResponse)
def onboard_job(job_id: int, request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    job = db.get(OnboardingJob, job_id) or _404()
    return render(request, "job.html", job=job)


# ---------------------------------------------------------------- groups
@app.get("/groups", response_class=HTMLResponse)
def groups_page(request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    return render(request, "groups.html", groups=db.query(DeviceGroup).order_by(DeviceGroup.name).all())


@app.post("/groups")
def groups_create(name: str = Form(...), description: str = Form(""), user: str = Depends(current_user),
                  db: Session = Depends(get_db)):
    db.add(DeviceGroup(name=name.strip(), description=description.strip()))
    db.add(AuditLog(actor=user, action="group-create", detail=name))
    db.commit()
    return RedirectResponse("/groups", status_code=303)


# ---------------------------------------------------------------- global object library
OBJECT_KINDS = {"address": "Address (subnet)", "fqdn": "FQDN", "iprange": "Address (IP range)",
                "service": "Service (TCP/UDP ports)"}


def build_object(kind: str, value: str, protocol: str) -> tuple[str, dict]:
    """Turn the simple form into a FortiOS CMDB body. Returns (library kind, data)."""
    v = value.strip()
    if kind == "address":
        return "address", {"type": "ipmask", "subnet": _cidr(v)}
    if kind == "fqdn":
        return "address", {"type": "fqdn", "fqdn": v}
    if kind == "iprange":
        start, end = [p.strip() for p in v.split("-", 1)]
        return "address", {"type": "iprange", "start-ip": start, "end-ip": end}
    if kind == "service":
        key = {"tcp": "tcp-portrange", "udp": "udp-portrange"}[protocol]
        return "service", {"protocol": "TCP/UDP/SCTP", key: v}
    raise ValueError(kind)


def _cidr(v: str) -> str:
    import ipaddress
    n = ipaddress.ip_network(v, strict=False)
    return f"{n.network_address} {n.netmask}"


@app.get("/objects", response_class=HTMLResponse)
def objects_page(request: Request, user: str = Depends(current_user), db: Session = Depends(get_db)):
    objs = db.query(GlobalObject).order_by(GlobalObject.kind, GlobalObject.name).all()
    return render(request, "objects.html", objects=objs, kinds=OBJECT_KINDS, error=None)


@app.post("/objects")
def objects_create(request: Request, kind: str = Form(...), name: str = Form(...), value: str = Form(...),
                   protocol: str = Form("tcp"), comment: str = Form(""), user: str = Depends(current_user),
                   db: Session = Depends(get_db)):
    try:
        lib_kind, data = build_object(kind, value, protocol)
    except Exception:
        objs = db.query(GlobalObject).order_by(GlobalObject.kind, GlobalObject.name).all()
        return render(request, "objects.html", objects=objs, kinds=OBJECT_KINDS,
                      error=f"Could not read the value {value!r} for {OBJECT_KINDS.get(kind, kind)}")
    db.add(GlobalObject(kind=lib_kind, name=name.strip(), data=data, comment=comment.strip()))
    db.add(AuditLog(actor=user, action="object-create", detail=f"{lib_kind} {name}"))
    db.commit()
    return RedirectResponse("/objects", status_code=303)


@app.post("/objects/{obj_id}/delete")
def objects_delete(obj_id: int, user: str = Depends(current_user), db: Session = Depends(get_db)):
    obj = db.get(GlobalObject, obj_id) or _404()
    db.query(ObjectAssignment).filter_by(global_object_id=obj.id).delete()
    db.delete(obj)
    db.add(AuditLog(actor=user, action="object-delete", detail=f"{obj.kind} {obj.name}"))
    db.commit()
    return RedirectResponse("/objects", status_code=303)


def _404():
    raise HTTPException(404)
