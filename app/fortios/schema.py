"""The FortiOS configuration tables the manager knows how to manage.

Each table says where it lives in the REST API (CMDB path), which attribute is its
key, which attributes the manager stores and compares, which scopes it can live in,
and which other tables it references (so dependencies are pushed first).

Only the attributes listed in ``fields`` are compared for drift and pushed. Anything
else a device has on the object is left untouched, so the manager never wipes a
setting it does not understand.
"""
from __future__ import annotations

from dataclasses import dataclass, field

SHARED = ("global", "group", "device")  # objects: global library, group, or one device
POLICY_SCOPES = ("group", "device")
DEVICE_ONLY = ("device",)


@dataclass(frozen=True)
class Table:
    key: str  # short id used by the manager, e.g. "address"
    path: str  # CMDB path, e.g. "firewall/address"
    label: str
    mkey: str = "name"  # primary key attribute on the FortiGate
    fields: tuple[str, ...] = ()
    scopes: tuple[str, ...] = SHARED
    # attribute -> table keys it may reference by name (list of {"name": ...} or a string)
    refs: dict[str, tuple[str, ...]] = field(default_factory=dict)
    order: int = 50  # push order: lower first; deletes run in reverse
    can_create: bool = True
    can_delete: bool = True
    singleton: bool = False  # e.g. system/dns: one object, no mkey
    secret_fields: tuple[str, ...] = ()  # write-only, never stored after commit
    menu: str = ""


ADDR_TABLES = ("address", "addrgrp")
SVC_TABLES = ("service", "servicegrp")

TABLES: dict[str, Table] = {
    t.key: t
    for t in [
        Table(
            "address", "firewall/address", "Addresses",
            fields=("name", "type", "subnet", "start-ip", "end-ip", "fqdn", "country", "comment", "color"),
            order=10, menu="policy",
        ),
        Table(
            "addrgrp", "firewall/addrgrp", "Address Groups",
            fields=("name", "member", "comment", "color"),
            refs={"member": ADDR_TABLES}, order=20, menu="policy",
        ),
        Table(
            "service", "firewall.service/custom", "Services",
            fields=("name", "category", "protocol", "tcp-portrange", "udp-portrange", "sctp-portrange",
                    "icmptype", "icmpcode", "protocol-number", "comment", "color"),
            order=10, menu="policy",
        ),
        Table(
            "servicegrp", "firewall.service/group", "Service Groups",
            fields=("name", "member", "comment", "color"),
            refs={"member": SVC_TABLES}, order=20, menu="policy",
        ),
        Table(
            "schedule", "firewall.schedule/recurring", "Schedules",
            fields=("name", "day", "start", "end", "color"),
            order=10, menu="policy",
        ),
        Table(
            "av", "antivirus/profile", "AntiVirus",
            fields=("name", "comment", "feature-set", "http", "ftp", "imap", "pop3", "smtp", "cifs"),
            scopes=POLICY_SCOPES + ("global",), order=30, menu="security",
        ),
        Table(
            "webfilter", "webfilter/profile", "Web Filter",
            fields=("name", "comment", "feature-set", "ftgd-wf", "web", "options"),
            scopes=POLICY_SCOPES + ("global",), order=30, menu="security",
        ),
        Table(
            "ips", "ips/sensor", "Intrusion Prevention",
            fields=("name", "comment", "block-malicious-url", "scan-botnet-connections", "entries"),
            scopes=POLICY_SCOPES + ("global",), order=30, menu="security",
        ),
        Table(
            "appctrl", "application/list", "Application Control",
            fields=("name", "comment", "other-application-action", "unknown-application-action", "entries"),
            scopes=POLICY_SCOPES + ("global",), order=30, menu="security",
        ),
        Table(
            "policy", "firewall/policy", "Firewall Policy",
            mkey="policyid",
            fields=("name", "status", "srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule",
                    "action", "nat", "logtraffic", "inspection-mode", "utm-status", "ssl-ssh-profile",
                    "av-profile", "webfilter-profile", "ips-sensor", "application-list", "comments"),
            scopes=POLICY_SCOPES,
            refs={
                "srcaddr": ADDR_TABLES, "dstaddr": ADDR_TABLES, "service": SVC_TABLES,
                "schedule": ("schedule",), "av-profile": ("av",), "webfilter-profile": ("webfilter",),
                "ips-sensor": ("ips",), "application-list": ("appctrl",),
            },
            order=90, menu="policy",
        ),
        Table(
            "interface", "system/interface", "Interfaces",
            fields=("name", "alias", "ip", "allowaccess", "status", "role", "mode", "type", "description"),
            scopes=DEVICE_ONLY, order=5, can_create=False, can_delete=False, menu="network",
        ),
        Table(
            "dns", "system/dns", "DNS", mkey="",
            fields=("primary", "secondary", "domain", "protocol", "server-hostname"),
            scopes=DEVICE_ONLY, order=5, can_create=False, can_delete=False, singleton=True, menu="network",
        ),
        Table(
            "admin", "system/admin", "Administrators",
            fields=("name", "accprofile", "trusthost1", "trusthost2", "trusthost3", "comments", "password"),
            scopes=DEVICE_ONLY, order=5, secret_fields=("password",), menu="system",
        ),
    ]
}

# Read-only attributes of interfaces that are imported for display but never pushed.
READ_ONLY_FIELDS = {"interface": {"name", "type", "mode", "role"}}

# Policy interface attributes; in a group these hold interface *roles* that each
# member maps to its own port names (60F "wan1" vs 40F "wan").
INTF_FIELDS = ("srcintf", "dstintf")


def table(key: str) -> Table:
    try:
        return TABLES[key]
    except KeyError as exc:
        raise KeyError(f"unknown table {key!r}") from exc


def ref_names(value) -> list[str]:
    """Names referenced by an attribute: FortiOS uses [{"name": x}, ...] or a plain string."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, dict) and item.get("name"):
                out.append(str(item["name"]))
            elif isinstance(item, str):
                out.append(item)
        return out
    return []


def clean(tkey: str, data: dict) -> dict:
    """Keep only the managed attributes of an object."""
    t = table(tkey)
    return {k: data[k] for k in t.fields if k in data}
