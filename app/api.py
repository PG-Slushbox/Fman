"""JSON API used by the GUI."""
from __future__ import annotations

import json
import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import __version__
from .auth import COOKIE, current_user, make_session, read_session
from .config import settings
from .db import (AuditLog, CommitLog, ConfigObject, Deployment, Device, DriftItem, Group, User, get_db)
from .fortios import capabilities as caps
from .fortios.client import FortiOSError, fetch_cert_fingerprint
from .fortios.schema import INTF_FIELDS, TABLES, ref_names, table
from .fortios.ssh import OnboardError, onboard
from .security import encrypt, hash_password, verify_password
from .services import commit as commit_svc
from .services.devices import refresh_status
from .services.render import normalize, scope_devices, subset_equal
from .services.sync import check_drift, import_device, resolve_drift

router = APIRouter(prefix="/api")
NAME_RE = re.compile(r"^[^\"\\]{1,79}$")


def audit(db: Session, user: User | None, action: str, detail: str = "") -> None:
    db.add(AuditLog(username=user.username if user else "", action=action, detail=detail[:2000]))


def iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


# ---------------------------------------------------------------- auth
class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


@router.get("/auth/state")
def auth_state(request: Request, db: Session = Depends(get_db)):
    user = read_session(request.cookies.get(COOKIE), db)
    return {"setup_needed": db.scalar(select(func.count(User.id))) == 0,
            "user": {"username": user.username, "role": user.role} if user else None}


def _set_cookie(resp: Response, user: User):
    resp.set_cookie(COOKIE, make_session(user), httponly=True, samesite="strict",
                    secure=settings.secure_cookies, max_age=settings.session_hours * 3600)


@router.post("/auth/setup")
def setup(body: Credentials, response: Response, db: Session = Depends(get_db)):
    if db.scalar(select(func.count(User.id))):
        raise HTTPException(409, "an admin account already exists")
    if len(body.password) < 8:
        raise HTTPException(422, "use at least 8 characters for the password")
    user = User(username=body.username.strip(), password_hash=hash_password(body.password), role="admin")
    db.add(user)
    audit(db, user, "setup", "first admin created")
    db.commit()
    _set_cookie(response, user)
    return {"ok": True}


@router.post("/auth/login")
def login(body: Credentials, response: Response, db: Session = Depends(get_db)):
    user = db.scalar(select(User).filter_by(username=body.username.strip()))
    if user is None or not verify_password(body.password, user.password_hash):
        raise HTTPException(401, "wrong username or password")
    _set_cookie(response, user)
    return {"ok": True}


@router.post("/auth/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE)
    return {"ok": True}


class PasswordChange(BaseModel):
    current: str
    new: str = Field(min_length=8, max_length=256)


@router.post("/auth/password")
def change_password(body: PasswordChange, response: Response, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    if not verify_password(body.current, user.password_hash):
        raise HTTPException(403, "current password is wrong")
    user.password_hash = hash_password(body.new)
    audit(db, user, "password", "GUI admin password changed")
    db.commit()
    _set_cookie(response, user)
    return {"ok": True}


# ---------------------------------------------------------------- meta
@router.get("/meta")
def meta(user: User = Depends(current_user)):
    return {
        "tables": {k: {"label": t.label, "path": t.path, "mkey": t.mkey, "fields": t.fields, "scopes": t.scopes,
                       "can_create": t.can_create, "can_delete": t.can_delete, "singleton": t.singleton,
                       "menu": t.menu} for k, t in TABLES.items()},
        "features": {k: {"label": f.label, "min_version": caps.fmt(f.min_version), "source": f.source,
                         "verify": f.verify} for k, f in caps.FEATURES.items()},
        "field_gates": [{"table": t, "field": a, "value": v, "feature": f}
                        for (t, a, v), f in caps.FIELD_VALUE_GATES.items()],
        "menu_gates": caps.MENU_GATES,
        "user": {"username": user.username, "role": user.role},
        "version": __version__,
    }


def _scope_features(db: Session, scope: str, scope_id: int | None) -> dict:
    devs = scope_devices(db, scope, scope_id)
    return caps.merge_features([(caps.parse_version(d.version), d.model) for d in devs])


@router.get("/scope/{scope}/{scope_id}/features")
def scope_features(scope: str, scope_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _scope_features(db, scope, scope_id if scope != "global" else None)


# ---------------------------------------------------------------- devices
def device_json(db: Session, d: Device) -> dict:
    v = caps.parse_version(d.version)
    return {
        "id": d.id, "name": d.name, "host": d.host, "https_port": d.https_port, "ssh_port": d.ssh_port,
        "vdom": d.vdom, "hostname": d.hostname, "model": d.model, "serial": d.serial, "version": d.version,
        "build": d.build, "train_supported": caps.train_supported(v), "two_gb": caps.is_two_gb(d.model),
        "group_id": d.group_id, "group": d.group.name if d.group else None, "intf_map": d.intf_map or {},
        "status": d.status, "status_detail": d.status_detail, "last_seen": iso(d.last_seen),
        "last_sync": iso(d.last_sync), "last_drift_check": iso(d.last_drift_check),
        "drift": db.scalar(select(func.count(DriftItem.id)).filter_by(device_id=d.id)),
        "resources": d.resources or {}, "features": caps.device_features(v, d.model),
        "tls_fingerprint": d.tls_fingerprint,
    }


@router.get("/devices")
def list_devices(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [device_json(db, d) for d in db.scalars(select(Device).order_by(Device.name))]


def _device(db: Session, device_id: int) -> Device:
    d = db.get(Device, device_id)
    if d is None:
        raise HTTPException(404, "device not found")
    return d


@router.get("/devices/{device_id}")
def get_device(device_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return device_json(db, _device(db, device_id))


class OnboardBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    host: str = Field(min_length=1, max_length=255)
    ssh_port: int = 22
    https_port: int = 443
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(max_length=256)
    trusthost: str = ""
    vdom: str = "root"
    group_id: int | None = None


@router.post("/devices/onboard")
async def onboard_device(body: OnboardBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.scalar(select(Device).filter_by(name=body.name.strip())):
        raise HTTPException(409, f"a device called {body.name!r} already exists")
    try:
        res = await onboard(body.host.strip(), body.ssh_port, body.username, body.password,
                            api_user=settings.api_user, trusthost=body.trusthost.strip() or settings.trusthost,
                            vdom=body.vdom.strip() or "root", timeout=settings.ssh_timeout,
                            command_timeout=settings.ssh_command_timeout)
    except OnboardError as exc:
        raise HTTPException(400, f"Onboarding failed: {exc}") from exc
    fingerprint = ""
    try:
        import os
        if os.environ.get("FMAN_SIM_HTTP") != "1":
            fingerprint = await fetch_cert_fingerprint(body.host.strip(), body.https_port)
    except OSError as exc:
        raise HTTPException(400, f"SSH worked but HTTPS port {body.https_port} is not reachable: {exc}") from exc
    d = Device(name=body.name.strip(), host=body.host.strip(), ssh_port=body.ssh_port, https_port=body.https_port,
               vdom=body.vdom or "root", hostname=res.hostname, model=res.model, serial=res.serial,
               version=res.version, build=res.build, api_user=settings.api_user,
               api_token_enc=encrypt(res.api_token), ssh_hostkey=res.host_key, tls_fingerprint=fingerprint,
               status="online")
    db.add(d)
    db.commit()
    warnings = []
    if not caps.train_supported(caps.parse_version(res.version)):
        warnings.append(f"FortiOS {res.version} is outside the supported 7.2/7.4/7.6 trains.")
    try:
        counts = await import_device(db, d)
        await refresh_status(db, d)
    except FortiOSError as exc:
        d.status, d.status_detail = "error", str(exc)
        db.commit()
        warnings.append(f"API admin was created but the first config import failed: {exc}")
        counts = {}
    if body.group_id:
        try:
            _join_group(db, d, body.group_id)
        except HTTPException as exc:
            warnings.append(f"Not added to the group: {exc.detail}")
    audit(db, user, "onboard", f"{d.name} {d.host} {d.model} {d.version}")
    db.commit()
    return {"device": device_json(db, d), "imported": counts, "warnings": warnings,
            "trusthost": res.trusthost}


class DevicePatch(BaseModel):
    name: str | None = None
    group_id: int | None = Field(default=None)
    leave_group: bool = False
    keep_group_objects: bool = True
    intf_map: dict[str, list[str]] | None = None


@router.patch("/devices/{device_id}")
def patch_device(device_id: int, body: DevicePatch, user: User = Depends(current_user), db: Session = Depends(get_db)):
    d = _device(db, device_id)
    if body.name and body.name != d.name:
        d.name = body.name.strip()
    if body.intf_map is not None:
        d.intf_map = {k: [p for p in v if p] for k, v in body.intf_map.items()}
    if body.leave_group and d.group_id:
        _leave_group(db, d, keep=body.keep_group_objects)
    elif body.group_id and body.group_id != d.group_id:
        if d.group_id:
            raise HTTPException(409, "a firewall can only be in one group: remove it from its current group first")
        _join_group(db, d, body.group_id)
    audit(db, user, "device.update", d.name)
    db.commit()
    return device_json(db, d)


@router.delete("/devices/{device_id}")
def delete_device(device_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    d = _device(db, device_id)
    audit(db, user, "device.remove", f"{d.name} (removed from manager; nothing changed on the FortiGate)")
    db.delete(d)
    db.commit()
    return {"ok": True}


@router.post("/devices/{device_id}/refresh")
async def refresh_device(device_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    d = _device(db, device_id)
    await refresh_status(db, d)
    return device_json(db, d)


@router.post("/devices/{device_id}/repin")
async def repin_device(device_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    d = _device(db, device_id)
    try:
        d.tls_fingerprint = await fetch_cert_fingerprint(d.host, d.https_port)
    except OSError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, user, "device.repin", d.name)
    db.commit()
    return device_json(db, d)


@router.post("/devices/{device_id}/drift")
async def run_drift(device_id: int, force: bool = False, user: User = Depends(current_user),
                    db: Session = Depends(get_db)):
    d = _device(db, device_id)
    try:
        return await check_drift(db, d, force=force)
    except FortiOSError as exc:
        d.status, d.status_detail = "offline", str(exc)
        db.commit()
        raise HTTPException(502, str(exc)) from exc


@router.get("/devices/{device_id}/drift")
def get_drift(device_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    _device(db, device_id)
    out = []
    for it in db.scalars(select(DriftItem).filter_by(device_id=device_id)):
        obj = db.get(ConfigObject, it.object_id) if it.object_id else None
        out.append({"id": it.id, "table": it.tbl, "table_label": TABLES[it.tbl].label, "name": it.name,
                    "kind": it.kind, "scope": obj.scope if obj else "device", "device_data": it.device_data,
                    "stored_data": it.stored_data, "detected_at": iso(it.detected_at)})
    return out


class ResolveBody(BaseModel):
    how: str  # pull | push


@router.post("/drift/{item_id}/resolve")
async def resolve(item_id: int, body: ResolveBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    it = db.get(DriftItem, item_id)
    if it is None:
        raise HTTPException(404, "drift item not found")
    if body.how not in ("pull", "push"):
        raise HTTPException(422, "how must be pull or push")
    try:
        msg = await resolve_drift(db, it, body.how)
    except (ValueError, FortiOSError) as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, user, f"drift.{body.how}", msg)
    db.commit()
    return {"ok": True, "message": msg}


# ---------------------------------------------------------------- groups
def group_json(db: Session, g: Group) -> dict:
    devs = list(db.scalars(select(Device).filter_by(group_id=g.id).order_by(Device.name)))
    versions = sorted({d.version for d in devs if d.version})
    return {"id": g.id, "name": g.name, "description": g.description, "roles": g.roles or [],
            "devices": [{"id": d.id, "name": d.name, "version": d.version, "model": d.model, "status": d.status,
                         "intf_map": d.intf_map or {}} for d in devs],
            "versions": versions, "mixed_versions": len({v.rsplit('.', 1)[0] for v in versions}) > 1,
            "features": caps.merge_features([(caps.parse_version(d.version), d.model) for d in devs]),
            "objects": db.scalar(select(func.count(ConfigObject.id)).filter_by(scope="group", group_id=g.id,
                                                                              deleted=False))}


class GroupBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str = ""
    roles: list[str] = Field(default_factory=lambda: ["WAN", "LAN"])


@router.get("/groups")
def list_groups(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [group_json(db, g) for g in db.scalars(select(Group).order_by(Group.name))]


@router.post("/groups")
def create_group(body: GroupBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    if db.scalar(select(Group).filter_by(name=body.name.strip())):
        raise HTTPException(409, "a group with that name exists")
    g = Group(name=body.name.strip(), description=body.description,
              roles=[r.strip() for r in body.roles if r.strip()])
    db.add(g)
    audit(db, user, "group.create", g.name)
    db.commit()
    return group_json(db, g)


@router.get("/groups/{group_id}")
def get_group(group_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return group_json(db, _group(db, group_id))


def _group(db: Session, group_id: int) -> Group:
    g = db.get(Group, group_id)
    if g is None:
        raise HTTPException(404, "group not found")
    return g


@router.patch("/groups/{group_id}")
def update_group(group_id: int, body: GroupBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _group(db, group_id)
    g.name, g.description = body.name.strip(), body.description
    g.roles = [r.strip() for r in body.roles if r.strip()]
    audit(db, user, "group.update", g.name)
    db.commit()
    return group_json(db, g)


@router.delete("/groups/{group_id}")
def delete_group(group_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    g = _group(db, group_id)
    for d in list(db.scalars(select(Device).filter_by(group_id=g.id))):
        _leave_group(db, d, keep=True)
    db.flush()
    db.delete(g)
    audit(db, user, "group.delete", g.name)
    db.commit()
    return {"ok": True}


def _join_group(db: Session, d: Device, group_id: int) -> None:
    g = _group(db, group_id)
    conflicts, merges = [], []
    for go in db.scalars(select(ConfigObject).filter_by(scope="group", group_id=g.id, deleted=False)):
        local = db.scalar(select(ConfigObject).filter_by(scope="device", device_id=d.id, tbl=go.tbl,
                                                         name=go.name, deleted=False))
        if local is None:
            continue
        if go.tbl != "policy" and subset_equal(go.data, local.data) and subset_equal(local.data, go.data):
            merges.append((go, local))
        else:
            conflicts.append(f"{TABLES[go.tbl].label}: {go.name}")
    if conflicts:
        raise HTTPException(409, "these objects exist on the firewall with different settings than the group: "
                                 + ", ".join(conflicts[:20]) + ". Rename or delete them on the device first.")
    for go, local in merges:  # identical copies: hand the device's copy over to the group object
        dep = db.scalar(select(Deployment).filter_by(object_id=local.id, device_id=d.id))
        if dep:
            dep.object_id = go.id
        db.delete(local)
    d.group_id = g.id
    d.intf_map = {r: v for r, v in (d.intf_map or {}).items() if r in (g.roles or [])}


def _leave_group(db: Session, d: Device, keep: bool) -> None:
    """Leaving a group: with keep, the group's objects become this device's own copies
    (nothing changes on the firewall); without it, they are removed at the next commit."""
    from .services.render import effective
    if keep:
        rendered = effective(db, d)
        for r in rendered.values():
            o = r.obj
            if o.scope != "group":
                continue
            copy = ConfigObject(scope="device", device_id=d.id, tbl=o.tbl, name=o.name,
                                data=dict(r.data), seq=o.seq)
            db.add(copy)
            db.flush()
            dep = db.scalar(select(Deployment).filter_by(object_id=o.id, device_id=d.id))
            if dep:
                dep.object_id = copy.id
    d.group_id = None


# ---------------------------------------------------------------- objects
def _object_status(db: Session) -> dict[int, set[str]]:
    status: dict[int, set[str]] = {}
    for ops in commit_svc.plan_all(db).values():
        for op in ops:
            status.setdefault(op.obj.id, set()).add(op.action)
    return status


def object_json(o: ConfigObject, status: dict[int, set[str]] | None = None) -> dict:
    t = TABLES[o.tbl]
    data = {k: v for k, v in o.data.items() if k not in t.secret_fields}
    return {"id": o.id, "scope": o.scope, "group_id": o.group_id, "device_id": o.device_id, "table": o.tbl,
            "name": o.name, "data": data, "seq": o.seq, "deleted": o.deleted,
            "secret_set": bool(o.secret_enc), "pending": sorted((status or {}).get(o.id, set())),
            "updated_at": iso(o.updated_at)}


@router.get("/objects")
def list_objects(table_key: str = "", scope: str = "", scope_id: int | None = None, include_inherited: bool = False,
                 user: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(ConfigObject)
    if table_key:
        q = q.filter_by(tbl=table_key)
    rows: list[ConfigObject] = []
    if scope == "device" and include_inherited:
        d = _device(db, scope_id)
        rows += db.scalars(q.filter_by(scope="device", device_id=d.id)).all()
        if d.group_id:
            rows += db.scalars(q.filter_by(scope="group", group_id=d.group_id)).all()
        if table_key != "policy":
            rows += db.scalars(q.filter_by(scope="global")).all()
    elif scope == "device":
        rows = db.scalars(q.filter_by(scope="device", device_id=scope_id)).all()
    elif scope == "group":
        rows = db.scalars(q.filter_by(scope="group", group_id=scope_id)).all()
    elif scope == "global":
        rows = db.scalars(q.filter_by(scope="global")).all()
    else:
        rows = db.scalars(q).all()
    status = _object_status(db)
    scope_rank = {"group": 0, "device": 1, "global": 2}
    rows = sorted(rows, key=lambda o: (scope_rank[o.scope], o.seq, o.name.lower()) if o.tbl == "policy"
                  else (o.name.lower(), scope_rank[o.scope]))
    return [object_json(o, status) for o in rows]


class ObjectBody(BaseModel):
    scope: str
    scope_id: int | None = None
    table: str
    data: dict
    secret: dict | None = None  # write-only attributes such as an admin password


def _clash(db: Session, scope: str, scope_id: int | None, tkey: str, name: str, exclude_id: int | None) -> str:
    """Names must be unique across the global library, a group and its members."""
    from .fortios.schema import ADDR_TABLES, SVC_TABLES
    family = next((f for f in (ADDR_TABLES, SVC_TABLES) if tkey in f), (tkey,))
    q = select(ConfigObject).where(ConfigObject.tbl.in_(family), ConfigObject.name == name,
                                   ConfigObject.deleted.is_(False))
    if exclude_id:
        q = q.where(ConfigObject.id != exclude_id)
    for o in db.scalars(q):
        if tkey == "policy" and o.scope == "global":
            continue
        if scope == "global" or o.scope == "global":
            return f"'{name}' already exists ({o.scope})"
        if scope == "group":
            members = {d.id for d in scope_devices(db, "group", scope_id)}
            if (o.scope == "group" and o.group_id == scope_id) or (o.scope == "device" and o.device_id in members):
                return f"'{name}' already exists in this group or on one of its firewalls"
        if scope == "device":
            d = db.get(Device, scope_id)
            if (o.scope == "device" and o.device_id == scope_id) or (o.scope == "group" and d and o.group_id == d.group_id):
                return f"'{name}' already exists on this firewall or in its group"
    return ""


def _validate(db: Session, body: ObjectBody, obj: ConfigObject | None = None) -> tuple[str, dict]:
    if body.table not in TABLES:
        raise HTTPException(422, f"unknown table {body.table}")
    t = table(body.table)
    if body.scope not in t.scopes:
        raise HTTPException(422, f"{t.label} cannot be stored at {body.scope} scope")
    if body.scope == "device":
        _device(db, body.scope_id)
    elif body.scope == "group":
        _group(db, body.scope_id)
    data = normalize(body.table, body.data)
    if t.singleton:
        name = t.key
    else:
        name = str(data.get("name") if t.mkey == "policyid" else data.get(t.mkey, "")).strip()
        if not name or not NAME_RE.match(name):
            raise HTTPException(422, "a name is required (max 79 characters, no quotes or backslashes)")
        if t.mkey != "policyid":
            data[t.mkey] = name
        else:
            data["name"] = name
    if obj is None and not t.can_create:
        raise HTTPException(422, f"{t.label} entries come from the device and cannot be created here")
    clash = _clash(db, body.scope, body.scope_id, body.table, name, obj.id if obj else None)
    if clash:
        raise HTTPException(409, clash)
    if body.table == "policy":
        for attr in ("srcintf", "dstintf", "srcaddr", "dstaddr", "service"):
            if not ref_names(data.get(attr)):
                raise HTTPException(422, f"policy needs at least one {attr}")
        data.setdefault("schedule", "always")
        data.setdefault("action", "accept")
        if body.scope == "group":
            roles = set(_group(db, body.scope_id).roles or []) | {"any"}
            bad = [r for a in INTF_FIELDS for r in ref_names(data.get(a)) if r not in roles]
            if bad:
                raise HTTPException(422, f"group policies use interface roles; unknown role(s): {', '.join(bad)}")
    return name, data


def _scope_ids(scope: str, scope_id: int | None) -> dict:
    return {"group_id": scope_id if scope == "group" else None, "device_id": scope_id if scope == "device" else None}


@router.post("/objects")
def create_object(body: ObjectBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    name, data = _validate(db, body)
    seq = 0
    if body.table == "policy":
        last = db.scalar(select(func.max(ConfigObject.seq)).filter_by(tbl="policy", scope=body.scope,
                                                                     **_scope_ids(body.scope, body.scope_id)))
        seq = (last or 0) + 10
    # Re-use a tombstone of the same name so the unique constraint holds.
    o = db.scalar(select(ConfigObject).filter_by(scope=body.scope, tbl=body.table, name=name, deleted=True,
                                                 **_scope_ids(body.scope, body.scope_id)))
    if o is None:
        o = ConfigObject(scope=body.scope, tbl=body.table, name=name, **_scope_ids(body.scope, body.scope_id))
        db.add(o)
    o.data, o.seq, o.deleted = data, seq, False
    if body.secret:
        o.secret_enc = encrypt(json.dumps({k: v for k, v in body.secret.items() if v}))
    audit(db, user, "object.create", f"{body.table} {name} ({body.scope})")
    db.commit()
    return object_json(o, _object_status(db))


def _obj(db: Session, object_id: int) -> ConfigObject:
    o = db.get(ConfigObject, object_id)
    if o is None or o.deleted:
        raise HTTPException(404, "object not found")
    return o


@router.put("/objects/{object_id}")
def update_object(object_id: int, body: ObjectBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    o = _obj(db, object_id)
    body.scope, body.scope_id, body.table = o.scope, o.group_id or o.device_id, o.tbl
    name, data = _validate(db, body, o)
    t = TABLES[o.tbl]
    if name != o.name and t.mkey != "policyid":
        raise HTTPException(422, "renaming is not supported; create a new object and delete this one")
    if o.tbl == "interface":  # read-only attributes stay as imported
        for k in ("name", "type", "mode", "role"):
            if k in o.data:
                data[k] = o.data[k]
    o.data, o.name = data, name
    if body.secret and any(body.secret.values()):
        o.secret_enc = encrypt(json.dumps({k: v for k, v in body.secret.items() if v}))
    audit(db, user, "object.update", f"{o.tbl} {o.name} ({o.scope})")
    db.commit()
    return object_json(o, _object_status(db))


@router.delete("/objects/{object_id}")
def delete_object(object_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    o = _obj(db, object_id)
    if not TABLES[o.tbl].can_delete:
        raise HTTPException(422, f"{TABLES[o.tbl].label} cannot be deleted here")
    used = _used_by(db, o)
    if used:
        raise HTTPException(409, f"'{o.name}' is used by: {', '.join(used[:10])}")
    if db.scalars(select(Deployment).filter_by(object_id=o.id)).first():
        o.deleted = True  # removed from devices at the next commit
    else:
        db.delete(o)
    audit(db, user, "object.delete", f"{o.tbl} {o.name} ({o.scope})")
    db.commit()
    return {"ok": True}


def _used_by(db: Session, o: ConfigObject) -> list[str]:
    users = []
    for other in db.scalars(select(ConfigObject).filter_by(deleted=False)):
        t = TABLES[other.tbl]
        for attr, targets in t.refs.items():
            if o.tbl in targets and o.name in ref_names(other.data.get(attr)):
                users.append(f"{t.label[:-1] if t.label.endswith('s') else t.label} {other.name}")
    return users


class MoveBody(BaseModel):
    before_id: int | None = None
    after_id: int | None = None


@router.post("/objects/{object_id}/move")
def move_policy(object_id: int, body: MoveBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    o = _obj(db, object_id)
    if o.tbl != "policy":
        raise HTTPException(422, "only policies can be moved")
    peers = sorted(db.scalars(select(ConfigObject).filter_by(tbl="policy", scope=o.scope, group_id=o.group_id,
                                                             device_id=o.device_id, deleted=False)),
                   key=lambda p: (p.seq, p.id))
    peers = [p for p in peers if p.id != o.id]
    ref = body.before_id or body.after_id
    idx = next((i for i, p in enumerate(peers) if p.id == ref), None)
    if idx is None:
        raise HTTPException(422, "policies can only be moved within the same scope (group policies stay above "
                                 "device policies)")
    peers.insert(idx if body.before_id else idx + 1, o)
    for i, p in enumerate(peers):
        p.seq = (i + 1) * 10
    audit(db, user, "policy.move", o.name)
    db.commit()
    return {"ok": True}


class PromoteBody(BaseModel):
    to: str  # group | global


@router.post("/objects/{object_id}/promote")
def promote(object_id: int, body: PromoteBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Move a device object into its group, or any object into the global library,
    so other firewalls can use it."""
    o = _obj(db, object_id)
    if o.tbl == "policy" or o.tbl not in TABLES or body.to not in TABLES[o.tbl].scopes:
        raise HTTPException(422, f"{TABLES[o.tbl].label} cannot be moved to {body.to}")
    if body.to == "group":
        d = _device(db, o.device_id) if o.scope == "device" else None
        if d is None or not d.group_id:
            raise HTTPException(422, "only an object of a firewall that is in a group can be moved to the group")
        target = {"scope": "group", "group_id": d.group_id, "device_id": None}
    else:
        target = {"scope": "global", "group_id": None, "device_id": None}
    others = [x for x in db.scalars(select(ConfigObject).filter_by(tbl=o.tbl, name=o.name, deleted=False))
              if x.id != o.id]
    for x in others:
        same = subset_equal(x.data, o.data) and subset_equal(o.data, x.data)
        in_reach = target["scope"] == "global" or x.scope == "global" or x.group_id == target["group_id"] or (
            x.scope == "device" and db.get(Device, x.device_id).group_id == target["group_id"])
        if in_reach and not same:
            raise HTTPException(409, f"another '{o.name}' with different settings exists ({x.scope})")
    for x in others:  # identical copies elsewhere are merged into the promoted object
        if subset_equal(x.data, o.data) and subset_equal(o.data, x.data) and x.scope != "global":
            for dep in db.scalars(select(Deployment).filter_by(object_id=x.id)):
                if not db.scalar(select(Deployment).filter_by(object_id=o.id, device_id=dep.device_id)):
                    dep.object_id = o.id
            db.flush()
            db.delete(x)
    for k, v in target.items():
        setattr(o, k, v)
    audit(db, user, "object.promote", f"{o.tbl} {o.name} -> {body.to}")
    db.commit()
    return object_json(o, _object_status(db))


@router.get("/scope-options")
def scope_options(scope: str, table_key: str, scope_id: int | None = None, user: User = Depends(current_user),
                  db: Session = Depends(get_db)):
    """Names a form can reference from this scope (for pickers)."""
    from .fortios.schema import ADDR_TABLES, SVC_TABLES
    family = next((f for f in (ADDR_TABLES, SVC_TABLES) if table_key in f), (table_key,))
    q = select(ConfigObject).where(ConfigObject.tbl.in_(family), ConfigObject.deleted.is_(False))
    names: dict[str, str] = {}
    for o in db.scalars(q.where(ConfigObject.scope == "global")):
        names[o.name] = "global"
    if scope == "device":
        d = _device(db, scope_id)
        if d.group_id:
            for o in db.scalars(q.where(ConfigObject.scope == "group", ConfigObject.group_id == d.group_id)):
                names[o.name] = "group"
        for o in db.scalars(q.where(ConfigObject.scope == "device", ConfigObject.device_id == d.id)):
            names[o.name] = "device"
    elif scope == "group":
        for o in db.scalars(q.where(ConfigObject.scope == "group", ConfigObject.group_id == scope_id)):
            names[o.name] = "group"
        members = scope_devices(db, "group", scope_id)
        common: set[str] | None = None
        for d in members:  # names every member already has (built-ins such as "all", "ALL")
            have = {o.name for o in db.scalars(q.where(ConfigObject.scope == "device",
                                                         ConfigObject.device_id == d.id))}
            common = have if common is None else common & have
        for n in sorted(common or []):
            names.setdefault(n, "on every member")
    return [{"name": n, "source": src} for n, src in sorted(names.items(), key=lambda x: x[0].lower())]


# ---------------------------------------------------------------- commit
@router.get("/commit/preview")
def commit_preview(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return commit_svc.summarize(db, commit_svc.plan_all(db))


class CommitBody(BaseModel):
    device_ids: list[int] | None = None


@router.post("/commit")
async def commit(body: CommitBody, user: User = Depends(current_user), db: Session = Depends(get_db)):
    log = await commit_svc.run_commit(db, user.username, body.device_ids)
    audit(db, user, "commit", f"#{log.id} {log.status}")
    db.commit()
    return {"id": log.id, "status": log.status, "result": log.result}


@router.get("/commits")
def commits(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(CommitLog).order_by(CommitLog.id.desc()).limit(50))
    return [{"id": c.id, "created_at": iso(c.created_at), "username": c.username, "status": c.status,
             "total": (c.summary or {}).get("total", 0), "result": c.result} for c in rows]


# ---------------------------------------------------------------- dashboard
@router.get("/dashboard")
def dashboard(user: User = Depends(current_user), db: Session = Depends(get_db)):
    devices = [device_json(db, d) for d in db.scalars(select(Device).order_by(Device.name))]
    summary = commit_svc.summarize(db, commit_svc.plan_all(db))
    by_version: dict[str, int] = {}
    by_model: dict[str, int] = {}
    for d in devices:
        train = ".".join(d["version"].split(".")[:2]) if d["version"] else "unknown"
        by_version[train] = by_version.get(train, 0) + 1
        by_model[d["model"] or "unknown"] = by_model.get(d["model"] or "unknown", 0) + 1
    audit_rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(10))
    return {
        "devices": devices,
        "groups": db.scalar(select(func.count(Group.id))),
        "online": sum(1 for d in devices if d["status"] == "online"),
        "drift_devices": sum(1 for d in devices if d["drift"]),
        "pending": summary["total"],
        "by_version": by_version, "by_model": by_model,
        "global_objects": db.scalar(select(func.count(ConfigObject.id)).filter_by(scope="global", deleted=False)),
        "recent": [{"at": iso(a.at), "user": a.username, "action": a.action, "detail": a.detail} for a in audit_rows],
        "drift_interval_min": settings.drift_interval_min,
    }


@router.get("/pending")
def pending(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return {"total": commit_svc.pending_count(db)}
