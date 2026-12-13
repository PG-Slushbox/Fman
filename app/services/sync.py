"""Drift detection and sync between the stored configuration and the running FortiGate.

* check_drift   - read every managed CMDB path and compare it, entry by entry, with StoredSection.
* pull_running  - accept the running config: overwrite StoredSection with what the device has.
* push_stored   - make the device match StoredSection (create / update, optionally delete extras).

Every pull and push takes a full-text backup first so a bad push can be rolled back by hand.
"""
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable

from sqlalchemy.orm import Session

from ..crypto import box
from ..fortios.rest import MANAGED_PATHS, FortiGateREST, normalize
from ..models import AuditLog, ConfigSnapshot, Device, StoredSection, utcnow

# Push order: things that are referenced go first. Deletes run in reverse.
PUSH_ORDER = list(MANAGED_PATHS)
# Fields FortiOS returns masked/encrypted; never send them back on a push.
SECRET_KEYS = {"password", "passwd", "psksecret", "key", "private-key", "ppk-secret"}


def digest(data: Any) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def rest_for(device: Device) -> FortiGateREST:
    return rest_factory(device)


def _default_rest_factory(device: Device) -> FortiGateREST:
    return FortiGateREST(device.mgmt_ip, device.https_port, box().decrypt(device.api_token_enc),
                         device.version_tree, device.tls_cert_fp)


rest_factory: Callable[[Device], FortiGateREST] = _default_rest_factory


@dataclass
class PathDiff:
    path: str
    added: list[str] = field(default_factory=list)     # on device, not stored
    removed: list[str] = field(default_factory=list)   # stored, not on device
    changed: list[str] = field(default_factory=list)
    singleton_changed: bool = False

    @property
    def in_sync(self) -> bool:
        return not (self.added or self.removed or self.changed or self.singleton_changed)


def _index(entries: list, mkey: str) -> dict[str, dict]:
    return {str(e.get(mkey)): e for e in entries}


def diff_path(path: str, stored: Any, running: Any) -> PathDiff:
    d = PathDiff(path)
    mkey = MANAGED_PATHS[path]["mkey"]
    if mkey is None or not isinstance(running, list):
        d.singleton_changed = normalize(stored) != normalize(running)
        return d
    s, r = _index(stored or [], mkey), _index(running or [], mkey)
    d.added = sorted(set(r) - set(s))
    d.removed = sorted(set(s) - set(r))
    d.changed = sorted(k for k in set(s) & set(r) if normalize(s[k]) != normalize(r[k]))
    # Policy order matters on a FortiGate even when every entry is the same.
    if path == "firewall/policy" and not d.changed and list(s) != list(r) and set(s) == set(r):
        d.changed = ["(policy order)"]
    return d


def _stored(db: Session, device: Device) -> dict[str, StoredSection]:
    return {s.path: s for s in db.query(StoredSection).filter_by(device_id=device.id)}


def _snapshot(db: Session, device: Device, api: FortiGateREST, reason: str) -> None:
    text = api.backup()
    db.add(ConfigSnapshot(device_id=device.id, reason=reason, firmware=device.firmware,
                          backup_text=text, digest=hashlib.sha256(text.encode()).hexdigest()))


def store_running(db: Session, device: Device, running: dict[str, Any], paths=None) -> None:
    existing = _stored(db, device)
    for path, data in running.items():
        if paths and path not in paths:
            continue
        row = existing.get(path)
        if row is None:
            db.add(StoredSection(device_id=device.id, path=path, data=data, digest=digest(data)))
        else:
            row.data, row.digest, row.updated_at = data, digest(data), utcnow()


def check_drift(db: Session, device: Device, actor: str = "system") -> list[PathDiff]:
    with rest_for(device) as api:
        running = api.read_managed()
    stored = _stored(db, device)
    diffs = [diff_path(p, stored[p].data if p in stored else [], running[p]) for p in MANAGED_PATHS]
    device.last_drift_check = device.last_seen = utcnow()
    device.status = "online" if all(d.in_sync for d in diffs) else "drift"
    db.add(AuditLog(actor=actor, action="drift-check", device_id=device.id,
                    detail=f"{sum(not d.in_sync for d in diffs)} section(s) out of sync"))
    db.commit()
    return diffs


def pull_running(db: Session, device: Device, actor: str, paths: list[str] | None = None) -> None:
    with rest_for(device) as api:
        _snapshot(db, device, api, "pull")
        store_running(db, device, api.read_managed(), paths)
    device.status, device.last_seen = "online", utcnow()
    db.add(AuditLog(actor=actor, action="pull", device_id=device.id, detail=", ".join(paths or ["all"])))
    db.commit()


def _clean(entry: dict) -> dict:
    return {k: v for k, v in entry.items() if k not in SECRET_KEYS}


def plan_push(db: Session, device: Device, running: dict[str, Any], paths=None, delete_extra=False):
    """Return the list of (op, path, mkey, body) needed to make the device match stored config."""
    stored = _stored(db, device)
    ops = []
    for path in PUSH_ORDER:
        if (paths and path not in paths) or path not in stored:
            continue
        mkey = MANAGED_PATHS[path]["mkey"]
        want, have = stored[path].data, running.get(path)
        if mkey is None:
            if normalize(want) != normalize(have):
                ops.append(("put", path, None, _clean(want)))
            continue
        s, r = _index(want, mkey), _index(have or [], mkey)
        for k, entry in s.items():
            if k not in r:
                ops.append(("post", path, k, _clean(entry)))
            elif normalize(entry) != normalize(r[k]):
                ops.append(("put", path, k, _clean(entry)))
    if delete_extra:
        for path in reversed(PUSH_ORDER):
            if (paths and path not in paths) or path not in stored or MANAGED_PATHS[path]["mkey"] is None:
                continue
            mkey = MANAGED_PATHS[path]["mkey"]
            extra = set(_index(running.get(path) or [], mkey)) - set(_index(stored[path].data, mkey))
            ops += [("delete", path, k, None) for k in sorted(extra)]
    return ops


def push_stored(db: Session, device: Device, actor: str, paths=None, delete_extra=False, dry_run=False):
    with rest_for(device) as api:
        ops = plan_push(db, device, api.read_managed(), paths, delete_extra)
        if dry_run or not ops:
            return ops
        _snapshot(db, device, api, "pre-push")
        for op, path, mkey, body in ops:
            if op == "post":
                api.cmdb_post(path, body)
            elif op == "put":
                if mkey is None:
                    api._request("PUT", f"/api/v2/cmdb/{path}", params={"vdom": "root"}, json=body)
                else:
                    api.cmdb_put(path, mkey, body)
            else:
                api.cmdb_delete(path, mkey)
        _snapshot(db, device, api, "post-push")
    device.status, device.last_seen = "online", utcnow()
    db.add(AuditLog(actor=actor, action="push", device_id=device.id, detail=f"{len(ops)} change(s)"))
    db.commit()
    return ops
