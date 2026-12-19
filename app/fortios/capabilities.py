"""What each firmware version (and hardware model) supports.

The GUI greys out a menu or field when a device, or any member of a group, lacks it,
and the commit summary flags changes that cannot be applied to an older device.

Entries come from Fortinet release notes; each one says where it came from. Items
marked ``verify`` have not been checked on real hardware yet.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

Version = tuple[int, int, int]

SUPPORTED_TRAINS = ((7, 2), (7, 4), (7, 6))

# Models with 2 GB RAM: proxy features removed from FortiOS 7.4.4 onward.
# Source: Fortinet community tech tip 316652 ("FortiGate with 2 GB RAM or less no
# longer supports proxy-related features"). 40F and 60F/61F are listed; 60E is not.
TWO_GB_MODELS = ("40F", "41F", "60F", "61F")


def parse_version(text: str | None) -> Version | None:
    if not text:
        return None
    m = re.search(r"v?(\d+)\.(\d+)\.(\d+)", text)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def fmt(v: Version | None) -> str:
    return "unknown" if v is None else f"{v[0]}.{v[1]}.{v[2]}"


def is_two_gb(model: str | None) -> bool:
    if not model:
        return False
    return any(re.search(rf"(?:FG|FWF|FortiGate|FortiWiFi)[-_ ]?{m}\b", model, re.I) or model.upper().endswith(m)
               for m in TWO_GB_MODELS)


@dataclass(frozen=True)
class Feature:
    key: str
    label: str
    min_version: Version = (7, 2, 0)
    max_version: Version | None = None  # removed after this version
    two_gb_from: Version | None = None  # unavailable on 2 GB models from this version
    source: str = ""
    verify: bool = False

    def supported(self, version: Version | None, model: str | None = None) -> tuple[bool, str]:
        if version is None:
            return True, ""
        if version < self.min_version:
            return False, f"needs FortiOS {fmt(self.min_version)} or later"
        if self.max_version and version > self.max_version:
            return False, f"removed after FortiOS {fmt(self.max_version)}"
        if self.two_gb_from and version >= self.two_gb_from and is_two_gb(model):
            return False, f"not available on 2 GB models from FortiOS {fmt(self.two_gb_from)}"
        return True, ""


FEATURES: dict[str, Feature] = {
    f.key: f
    for f in [
        Feature("proxy-inspection", "Proxy-based inspection", two_gb_from=(7, 4, 4),
                source="Fortinet tech tip 316652"),
        Feature("dns-doq-doh3", "DNS over QUIC / HTTP/3", min_version=(7, 4, 1),
                source="FortiOS 7.4.1 new features", verify=True),
        Feature("ha-checksums-api", "Config checksum API (cheap drift check)",
                source="GET /api/v2/monitor/system/ha-checksums", verify=True),
    ]
}

# Field values gated on a feature: (table, attribute, value) -> feature key.
FIELD_VALUE_GATES = {
    ("policy", "inspection-mode", "proxy"): "proxy-inspection",
    ("av", "feature-set", "proxy"): "proxy-inspection",
    ("webfilter", "feature-set", "proxy"): "proxy-inspection",
    ("dns", "protocol", "doq"): "dns-doq-doh3",
    ("dns", "protocol", "doh3"): "dns-doq-doh3",
}

# GUI menu entries gated on a feature (none of the first screens need one yet,
# but the GUI reads this map so new screens can be greyed out without code changes).
MENU_GATES: dict[str, str] = {}


def train_supported(version: Version | None) -> bool:
    return version is None or (version[0], version[1]) in SUPPORTED_TRAINS


def check_object(tkey: str, data: dict, version: Version | None, model: str | None) -> list[str]:
    """Problems applying an object to a device with this firmware/model."""
    problems = []
    for (t, attr, value), fkey in FIELD_VALUE_GATES.items():
        if t != tkey:
            continue
        v = data.get(attr)
        if v is not None and value in str(v).split():
            ok, why = FEATURES[fkey].supported(version, model)
            if not ok:
                problems.append(f"{attr}={value}: {FEATURES[fkey].label} {why}")
    return problems


def device_features(version: Version | None, model: str | None) -> dict[str, dict]:
    out = {}
    for f in FEATURES.values():
        ok, why = f.supported(version, model)
        out[f.key] = {"label": f.label, "supported": ok, "reason": why, "verify": f.verify}
    return out


def merge_features(devices: list[tuple[Version | None, str | None]]) -> dict[str, dict]:
    """A feature is supported in a group only if every member supports it."""
    merged: dict[str, dict] = {}
    for f in FEATURES.values():
        reasons = []
        for version, model in devices:
            ok, why = f.supported(version, model)
            if not ok:
                reasons.append(f"{model or 'device'} {fmt(version)}: {why}")
        merged[f.key] = {"label": f.label, "supported": not reasons, "reason": "; ".join(reasons),
                         "verify": f.verify}
    return merged
