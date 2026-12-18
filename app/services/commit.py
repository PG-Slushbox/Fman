"""Planning and pushing staged changes.

For each device the plan compares the effective config (what the stored config
says should be there) with the Deployment rows (what the manager last pushed or
imported). The difference is the list of changes. The commit popup shows that list
grouped by object, with the firewalls each change goes to; nothing is sent until
the admin confirms.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import CommitLog, ConfigObject, Deployment, Device, utcnow
from ..fortios.client import FortiOSError
from ..fortios.schema import TABLES, ref_names
from ..security import decrypt
from .devices import client_for
from .render import Rendered, effective, normalize, obj_hash, push_data, scope_label


@dataclass
class Op:
    action: str  # create | update | move | delete | skip
    obj: ConfigObject
    rendered: Rendered | None = None
    deployment: Deployment | None = None
    reason: str = ""
    fields: list[str] = field(default_factory=list)


def device_plan(db: Session, device: Device) -> list[Op]:
    desired = effective(db, device)
    deps = {d.object_id: d for d in db.scalars(select(Deployment).filter_by(device_id=device.id))}
    desired_ids = {r.obj.id for r in desired.values()}
    ops: list[Op] = []
    for r in desired.values():
        t = TABLES[r.obj.tbl]
        dep = deps.get(r.obj.id)
        if r.problems:
            ops.append(Op("skip", r.obj, r, dep, reason="; ".join(r.problems)))
            continue
        if dep is None:
            if not t.can_create:
                continue
            ops.append(Op("create", r.obj, r))
        elif dep.hash != r.hash or (r.obj.secret_enc and t.secret_fields):
            changed = [k for k in set(r.data) | set(dep.data) if r.data.get(k) != dep.data.get(k)]
            if r.obj.secret_enc:
                changed += list(t.secret_fields)
            ops.append(Op("update", r.obj, r, dep, fields=sorted(changed)))
        elif r.position is not None and dep.data.get("__pos") != r.position:
            ops.append(Op("move", r.obj, r, dep))
    for oid, dep in deps.items():
        if oid in desired_ids:
            continue
        obj = db.get(ConfigObject, oid)
        if obj is None or not TABLES[obj.tbl].can_delete:
            continue
        ops.append(Op("delete", obj, None, dep))
    return ops


def plan_all(db: Session, devices: list[Device] | None = None) -> dict[int, list[Op]]:
    devices = devices if devices is not None else list(db.scalars(select(Device)))
    return {d.id: device_plan(db, d) for d in devices}


def summarize(db: Session, plans: dict[int, list[Op]]) -> dict:
    """Grouped by object for the commit popup."""
    devices = {d.id: d for d in db.scalars(select(Device))}
    items: dict[tuple[int, str], dict] = {}
    per_device = {}
    for did, ops in plans.items():
        d = devices[did]
        counts = {}
        for op in ops:
            counts[op.action] = counts.get(op.action, 0) + 1
            key = (op.obj.id, op.action)
            item = items.setdefault(key, {
                "object_id": op.obj.id, "table": op.obj.tbl, "table_label": TABLES[op.obj.tbl].label,
                "name": op.obj.name, "scope": scope_label(db, op.obj), "action": op.action,
                "devices": [], "reasons": [], "fields": set(),
            })
            item["devices"].append({"id": did, "name": d.name, "version": d.version, "status": d.status})
            if op.reason:
                item["reasons"].append(f"{d.name}: {op.reason}")
            item["fields"].update(op.fields)
        if ops:
            per_device[did] = {"id": did, "name": d.name, "version": d.version, "status": d.status,
                               "group": d.group.name if d.group else None, "counts": counts}
    order = {"delete": 0, "create": 1, "update": 2, "move": 3, "skip": 4}
    out = sorted(items.values(), key=lambda i: (order[i["action"]], TABLES[i["table"]].order, i["name"]))
    for i in out:
        i["fields"] = sorted(i["fields"])
    pushable = sum(1 for i in out for _ in i["devices"] if i["action"] != "skip")
    return {"changes": out, "devices": list(per_device.values()), "total": pushable,
            "skipped": sum(len(i["devices"]) for i in out if i["action"] == "skip")}


def pending_count(db: Session) -> int:
    return summarize(db, plan_all(db))["total"]


def _sort_creates(ops: list[Op]) -> list[Op]:
    """Dependencies first: by table order, then members before groups that use them."""
    ops = sorted(ops, key=lambda o: (TABLES[o.obj.tbl].order, o.rendered.position or 0, o.obj.name))
    names = {(o.obj.tbl, o.obj.name) for o in ops}
    done: set[tuple[str, str]] = set()
    result: list[Op] = []
    remaining = list(ops)
    while remaining:
        progressed = False
        for op in list(remaining):
            t = TABLES[op.obj.tbl]
            needs = {(tk, n) for attr, tks in t.refs.items() for n in ref_names(op.rendered.data.get(attr))
                     for tk in tks if (tk, n) in names and (tk, n) != (op.obj.tbl, op.obj.name)}
            if needs <= done:
                result.append(op)
                done.add((op.obj.tbl, op.obj.name))
                remaining.remove(op)
                progressed = True
        if not progressed:  # circular reference; let the FortiGate report it
            result += remaining
            break
    return result


async def _enforce_policy_order(db: Session, client, device: Device) -> None:
    deps = db.scalars(select(Deployment).filter_by(device_id=device.id)).all()
    managed = []
    for dep in deps:
        obj = db.get(ConfigObject, dep.object_id)
        if obj and obj.tbl == "policy" and "__pos" in dep.data and dep.remote_mkey:
            managed.append((dep.data["__pos"], dep.remote_mkey))
    desired = [m for _, m in sorted(managed)]
    if not desired:
        return
    current = await client.policy_order()
    for i, pid in enumerate(desired):
        if pid not in current:
            continue
        if i == 0:
            if current[0] != pid:
                await client.move_policy(pid, before=current[0])
                current.remove(pid)
                current.insert(0, pid)
        else:
            prev = desired[i - 1]
            if prev in current and current.index(pid) != current.index(prev) + 1:
                await client.move_policy(pid, after=prev)
                current.remove(pid)
                current.insert(current.index(prev) + 1, pid)


async def push_device(db: Session, device: Device, ops: list[Op]) -> dict:
    results = []
    policy_touched = False
    try:
        client = client_for(device)
    except Exception as exc:  # noqa: BLE001
        return {"device": device.name, "ok": False, "error": str(exc), "ops": []}
    async with client:
        deletes = sorted((o for o in ops if o.action == "delete"), key=lambda o: -TABLES[o.obj.tbl].order)
        creates = _sort_creates([o for o in ops if o.action == "create"])
        updates = sorted((o for o in ops if o.action == "update"), key=lambda o: TABLES[o.obj.tbl].order)
        moves = [o for o in ops if o.action == "move"]
        for op in deletes + creates + updates + moves:
            t = TABLES[op.obj.tbl]
            entry = {"action": op.action, "table": op.obj.tbl, "name": op.obj.name, "ok": True}
            try:
                if op.action == "delete":
                    await client.delete(t, op.deployment.remote_mkey or op.obj.name)
                    db.delete(op.deployment)
                elif op.action in ("create", "update"):
                    data = push_data(op.obj.tbl, op.rendered.data)
                    if op.obj.secret_enc:
                        data.update({k: v for k, v in _secrets(op.obj).items()})
                    if op.action == "create":
                        if t.mkey == "policyid":
                            data["policyid"] = 0
                        mkey = await client.create(t, data)
                        dep = Deployment(object_id=op.obj.id, device_id=device.id, remote_mkey=str(mkey))
                        db.add(dep)
                    else:
                        dep = op.deployment
                        await client.update(t, dep.remote_mkey or op.obj.name, data)
                    stored = {k: v for k, v in op.rendered.data.items() if k not in t.secret_fields}
                    if op.rendered.position is not None:
                        stored["__pos"] = op.rendered.position
                    dep.data, dep.hash, dep.deployed_at = stored, op.rendered.hash, utcnow()
                    op.obj.secret_enc = ""  # write-only: dropped once pushed
                elif op.action == "move":
                    dep = op.deployment
                    dep.data = {**dep.data, "__pos": op.rendered.position}
                if t.key == "policy":
                    policy_touched = True
                db.commit()
            except FortiOSError as exc:
                db.rollback()
                entry.update(ok=False, error=str(exc))
            results.append(entry)
        if policy_touched:
            try:
                await _enforce_policy_order(db, client, device)
            except FortiOSError as exc:
                results.append({"action": "order", "table": "policy", "name": "(policy order)", "ok": False,
                                "error": str(exc)})
        try:
            device.last_checksum = await client.checksum()
        except FortiOSError:
            pass
        device.last_sync = utcnow()
        db.commit()
    return {"device": device.name, "ok": all(r["ok"] for r in results), "ops": results}


def _secrets(obj: ConfigObject) -> dict:
    import json
    try:
        return json.loads(decrypt(obj.secret_enc))
    except Exception:  # noqa: BLE001
        return {}


def _cleanup(db: Session) -> None:
    # Tombstones with nothing left on any device are removed for good.
    for obj in db.scalars(select(ConfigObject).filter_by(deleted=True)).all():
        if not db.scalars(select(Deployment).filter_by(object_id=obj.id)).first():
            db.delete(obj)
    db.commit()


async def run_commit(db: Session, username: str, device_ids: list[int] | None = None) -> CommitLog:
    devices = list(db.scalars(select(Device)))
    if device_ids:
        devices = [d for d in devices if d.id in set(device_ids)]
    plans = plan_all(db, devices)
    summary = summarize(db, plans)
    log = CommitLog(username=username, summary=summary, status="running")
    db.add(log)
    db.commit()
    results = []
    for d in devices:
        ops = [o for o in plans[d.id] if o.action != "skip"]
        if ops:
            results.append(await push_device(db, d, ops))
    _cleanup(db)
    ok = [r["ok"] for r in results]
    log.status = "ok" if all(ok) else ("failed" if not any(ok) else "partial")
    log.result = {"devices": results}
    db.commit()
    return log


def rehash(tkey: str, data: dict) -> tuple[dict, str]:
    data = normalize(tkey, data)
    return data, obj_hash(tkey, data)
