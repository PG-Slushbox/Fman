"""Normalising FortiOS data and working out each device's effective config.

A device's effective config is its own (device-scope) objects, plus its group's
shared objects, plus every global-library object those reference. Group policies
use interface roles, which are mapped to each member's own port names here.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import ConfigObject, Device, Group
from ..fortios import capabilities as caps
from ..fortios.schema import INTF_FIELDS, READ_ONLY_FIELDS, TABLES, clean, ref_names, table

MASK_FIELDS = {"subnet", "ip", "trusthost1", "trusthost2", "trusthost3"}


def strip_meta(value):
    if isinstance(value, dict):
        return {k: strip_meta(v) for k, v in value.items() if k not in ("q_origin_key",)}
    if isinstance(value, list):
        return [strip_meta(v) for v in value]
    return value


def to_ip_mask(value: str) -> str:
    """'10.0.0.0/24' -> '10.0.0.0 255.255.255.0' (FortiOS returns the dotted form)."""
    if not isinstance(value, str) or "/" not in value:
        return value
    try:
        net = ipaddress.ip_interface(value.strip())
    except ValueError:
        return value
    if net.version != 4:
        return value
    return f"{net.ip} {net.netmask}"


def normalize(tkey: str, data: dict) -> dict:
    data = clean(tkey, strip_meta(data or {}))
    for k in MASK_FIELDS:
        if k in data:
            data[k] = to_ip_mask(data[k])
    return data


def _canon(v):
    if isinstance(v, dict):
        return {k: _canon(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        return [_canon(x) for x in v]
    if v is None:
        return ""
    return str(v)


def obj_hash(tkey: str, data: dict) -> str:
    t = table(tkey)
    payload = {k: v for k, v in data.items() if k not in t.secret_fields}
    return hashlib.sha256(json.dumps(_canon(payload), sort_keys=True).encode()).hexdigest()


def subset_equal(stored, remote) -> bool:
    """True when every attribute the manager stores matches the device's value.
    Extra attributes the device has (defaults) are ignored."""
    if isinstance(stored, dict):
        if not isinstance(remote, dict):
            return False
        return all(subset_equal(v, remote.get(k)) for k, v in stored.items())
    if isinstance(stored, list):
        if not isinstance(remote, list) or len(stored) != len(remote):
            return False
        return all(subset_equal(a, b) for a, b in zip(stored, remote))
    return _canon(stored) == _canon(remote)


def diff_fields(stored: dict, remote: dict) -> list[str]:
    return [k for k, v in stored.items() if not subset_equal(v, (remote or {}).get(k))]


def push_data(tkey: str, data: dict) -> dict:
    """What is sent to the FortiGate: read-only attributes removed."""
    ro = READ_ONLY_FIELDS.get(tkey, set())
    out = {k: v for k, v in data.items() if k not in ro}
    if tkey == "policy":
        out.pop("policyid", None)
    return out


@dataclass
class Rendered:
    obj: ConfigObject
    data: dict
    hash: str
    position: int | None = None  # policies only
    problems: list[str] = field(default_factory=list)


def device_version(device: Device):
    return caps.parse_version(device.version)


def _objects(db: Session, **where) -> list[ConfigObject]:
    q = select(ConfigObject).filter_by(deleted=False, **where)
    return list(db.scalars(q))


def effective(db: Session, device: Device) -> dict[tuple[str, str], Rendered]:
    version = device_version(device)
    own = _objects(db, scope="device", device_id=device.id)
    grp = _objects(db, scope="group", group_id=device.group_id) if device.group_id else []
    glob = {(o.tbl, o.name): o for o in _objects(db, scope="global")}

    chosen: dict[tuple[str, str], ConfigObject] = {}
    problems: dict[tuple[str, str], list[str]] = {}
    for o in grp:
        chosen[(o.tbl, o.name)] = o
    for o in own:
        key = (o.tbl, o.name)
        if key in chosen:
            problems.setdefault(key, []).append(
                f"name clash: a {TABLES[o.tbl].label[:-1].lower()} called '{o.name}' exists both in the group "
                "and on this device; the device's own copy is used")
        chosen[key] = o

    # Pull in global objects referenced (transitively) by what is already chosen.
    pending = list(chosen.values())
    while pending:
        o = pending.pop()
        t = TABLES[o.tbl]
        for attr, targets in t.refs.items():
            for name in ref_names(o.data.get(attr)):
                if any((tk, name) in chosen for tk in targets):
                    continue
                for tk in targets:
                    g = glob.get((tk, name))
                    if g is not None:
                        chosen[(tk, name)] = g
                        pending.append(g)
                        break

    out: dict[tuple[str, str], Rendered] = {}
    for key, o in chosen.items():
        data = dict(o.data)
        probs = list(problems.get(key, []))
        if o.tbl == "policy" and o.scope == "group":
            for attr in INTF_FIELDS:
                mapped = []
                for role in ref_names(data.get(attr)):
                    ports = (device.intf_map or {}).get(role)
                    if role == "any":
                        mapped.append({"name": "any"})
                    elif ports:
                        mapped.extend({"name": p} for p in ports)
                    else:
                        probs.append(f"interface role '{role}' is not mapped on {device.name}")
                data[attr] = mapped
        probs += caps.check_object(o.tbl, data, version, device.model)
        out[key] = Rendered(obj=o, data=data, hash=obj_hash(o.tbl, data), problems=probs)

    # Policy positions: group policies first (in group order), then the device's own.
    # Policies that cannot be applied to this device take no position.
    pols = [r for r in out.values() if r.obj.tbl == "policy" and not r.problems]
    pols.sort(key=lambda r: (0 if r.obj.scope == "group" else 1, r.obj.seq, r.obj.id))
    for i, r in enumerate(pols):
        r.position = i
    return out


def scope_label(db: Session, o: ConfigObject) -> str:
    if o.scope == "global":
        return "Global library"
    if o.scope == "group":
        g = db.get(Group, o.group_id)
        return f"Group {g.name}" if g else "Group"
    d = db.get(Device, o.device_id)
    return f"Device {d.name}" if d else "Device"


def scope_devices(db: Session, scope: str, scope_id: int | None) -> list[Device]:
    if scope == "device":
        d = db.get(Device, scope_id)
        return [d] if d else []
    if scope == "group":
        return list(db.scalars(select(Device).filter_by(group_id=scope_id)))
    return list(db.scalars(select(Device)))
