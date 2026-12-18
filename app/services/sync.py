"""Importing a device's running config and checking it for drift.

Drift check: the cheap config checksum (GET monitor/system/ha-checksums) is read
first; when it has not changed since the last sync the full comparison is skipped.
Otherwise every managed table is read and compared, attribute by attribute, with
what the manager last pushed (only attributes the manager manages are compared).
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import ConfigObject, Deployment, Device, DriftItem, utcnow
from ..fortios.client import FortiOSError
from ..fortios.schema import TABLES, table
from .devices import client_for
from .render import diff_fields, normalize, obj_hash, subset_equal

DEVICE_TABLES = [t for t in TABLES.values() if "device" in t.scopes]


def remote_mkey(tkey: str, item: dict) -> str:
    t = table(tkey)
    if t.singleton:
        return ""
    return str(item.get(t.mkey, ""))


def object_name(tkey: str, item: dict) -> str:
    t = table(tkey)
    if t.singleton:
        return t.key
    if t.mkey == "policyid":
        return item.get("name") or f"policy-{item.get('policyid')}"
    return str(item.get(t.mkey, ""))


async def fetch_running(client) -> dict[str, list[dict]]:
    out = {}
    for t in DEVICE_TABLES:
        try:
            out[t.key] = await client.list_table(t)
        except FortiOSError as exc:
            if exc.status in (404, 405):  # table absent on this firmware/model
                out[t.key] = []
            else:
                raise
    return out


def import_item(db: Session, device: Device, tkey: str, item: dict, seq: int = 0,
                pos: int | None = None) -> ConfigObject:
    """Store one running object as a device-scope object in sync with the device."""
    t = table(tkey)
    remote = normalize(tkey, item)
    name = object_name(tkey, item)
    data = dict(remote)
    if t.mkey == "policyid":
        data.pop("policyid", None)
        data["name"] = name  # unnamed policies get a name; the next commit sets it on the device
        remote.pop("policyid", None)
    data.pop("password", None)
    remote.pop("password", None)
    obj = db.scalar(select(ConfigObject).filter_by(scope="device", device_id=device.id, tbl=tkey, name=name))
    if obj is None:
        obj = ConfigObject(scope="device", device_id=device.id, tbl=tkey, name=name)
        db.add(obj)
    obj.data, obj.seq, obj.deleted = data, seq, False
    db.flush()
    dep = db.scalar(select(Deployment).filter_by(object_id=obj.id, device_id=device.id))
    if dep is None:
        dep = Deployment(object_id=obj.id, device_id=device.id)
        db.add(dep)
    stored = dict(remote)
    if tkey == "policy":
        stored["__pos"] = pos if pos is not None else seq // 10
    dep.remote_mkey, dep.data, dep.hash, dep.deployed_at = remote_mkey(tkey, item), stored, obj_hash(tkey, remote), utcnow()
    return obj


async def import_device(db: Session, device: Device) -> dict:
    async with client_for(device) as c:
        running = await fetch_running(c)
        try:
            device.last_checksum = await c.checksum()
        except FortiOSError:
            device.last_checksum = ""
    counts = {}
    for tkey, items in running.items():
        for i, item in enumerate(items):
            import_item(db, device, tkey, item, seq=(i + 1) * 10, pos=i)
        counts[tkey] = len(items)
    device.last_sync = utcnow()
    db.commit()
    return counts


async def check_drift(db: Session, device: Device, force: bool = False) -> dict:
    async with client_for(device) as c:
        checksum = ""
        try:
            checksum = await c.checksum()
        except FortiOSError:
            pass
        if checksum and checksum == device.last_checksum and not force:
            device.last_drift_check = utcnow()
            db.commit()
            n = len(db.scalars(select(DriftItem).filter_by(device_id=device.id)).all())
            return {"checked": False, "reason": "config checksum unchanged since last sync", "drift": n}
        running = await fetch_running(c)

    deps = db.scalars(select(Deployment).filter_by(device_id=device.id)).all()
    known: dict[tuple[str, str], Deployment] = {}
    objs: dict[int, ConfigObject] = {}
    for dep in deps:
        obj = db.get(ConfigObject, dep.object_id)
        if obj is None:
            continue
        objs[dep.object_id] = obj
        known[(obj.tbl, dep.remote_mkey)] = dep

    for old in db.scalars(select(DriftItem).filter_by(device_id=device.id)).all():
        db.delete(old)
    items = []
    seen = set()
    for tkey, rows in running.items():
        t = TABLES[tkey]
        for row in rows:
            mk = remote_mkey(tkey, row)
            seen.add((tkey, mk))
            remote = normalize(tkey, row)
            dep = known.get((tkey, mk))
            if dep is None:
                if t.singleton:
                    continue
                items.append(DriftItem(device_id=device.id, tbl=tkey, name=object_name(tkey, row), remote_mkey=mk,
                                       kind="extra", device_data=remote, stored_data={}))
                continue
            stored = {k: v for k, v in dep.data.items() if not k.startswith("__") and k not in t.secret_fields}
            if not subset_equal(stored, remote):
                obj = objs[dep.object_id]
                items.append(DriftItem(device_id=device.id, object_id=obj.id, tbl=tkey, name=obj.name,
                                       remote_mkey=mk, kind="modified",
                                       device_data={k: remote.get(k) for k in diff_fields(stored, remote)},
                                       stored_data={k: stored.get(k) for k in diff_fields(stored, remote)}))
    for (tkey, mk), dep in known.items():
        if (tkey, mk) not in seen and tkey in running and not TABLES[tkey].singleton:
            obj = objs[dep.object_id]
            items.append(DriftItem(device_id=device.id, object_id=obj.id, tbl=tkey, name=obj.name, remote_mkey=mk,
                                   kind="missing", device_data={}, stored_data=dep.data))
    db.add_all(items)
    device.last_checksum = checksum or device.last_checksum
    device.last_drift_check = utcnow()
    db.commit()
    return {"checked": True, "drift": len(items)}


async def resolve_drift(db: Session, item: DriftItem, how: str) -> str:
    """how = 'pull' (accept the device's running value) or 'push' (stage the stored value)."""
    device = db.get(Device, item.device_id)
    obj = db.get(ConfigObject, item.object_id) if item.object_id else None
    dep = db.scalar(select(Deployment).filter_by(object_id=obj.id, device_id=device.id)) if obj else None
    t = TABLES[item.tbl]
    msg = ""
    if item.kind == "extra":
        if how == "pull":
            async with client_for(device) as c:
                row = await c.get_object(t, item.remote_mkey)
            if row is None:
                raise ValueError("the object is no longer on the device")
            import_item(db, device, item.tbl, row, seq=10_000)
            msg = "imported as a device object"
        else:
            # Push the stored config = remove the object from the device at next commit.
            tomb = ConfigObject(scope="device", device_id=device.id, tbl=item.tbl, name=item.name,
                                data=item.device_data, deleted=True)
            db.add(tomb)
            db.flush()
            db.add(Deployment(object_id=tomb.id, device_id=device.id, remote_mkey=item.remote_mkey,
                              data=item.device_data, hash="extra"))
            msg = "staged for deletion from the device"
    elif item.kind == "modified":
        if how == "pull":
            async with client_for(device) as c:
                row = await c.get_object(t, item.remote_mkey or obj.name)
            remote = normalize(item.tbl, row or {})
            remote.pop("policyid", None)
            remote.pop("password", None)
            if obj.scope == "group" and item.tbl == "policy":
                raise ValueError("group policies use interface roles; edit the group policy instead of pulling")
            new = dict(obj.data)
            new.update({k: remote[k] for k in t.fields if k in remote and k != "name"})
            obj.data = new
            stored = {k: v for k, v in remote.items() if k not in t.secret_fields}
            if "__pos" in dep.data:
                stored["__pos"] = dep.data["__pos"]
            dep.data, dep.hash = stored, obj_hash(item.tbl, new)
            msg = "stored config updated from the device" + (
                "; other group members now have a pending change" if obj.scope != "device" else "")
        else:
            dep.hash = "drift"
            msg = "stored config staged for the next commit"
    elif item.kind == "missing":
        if how == "pull":
            if obj.scope != "device":
                raise ValueError("this object is shared; push it back, or delete it from the group/library")
            db.delete(dep)
            obj.deleted = True
            msg = "removed from the stored config"
        else:
            db.delete(dep)
            msg = "staged to be re-created at the next commit"
    db.delete(item)
    db.commit()
    return msg
