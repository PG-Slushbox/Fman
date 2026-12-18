"""Opening API sessions to managed devices and refreshing their status."""
from __future__ import annotations

import os

from sqlalchemy.orm import Session

from ..config import settings
from ..db import Device, utcnow
from ..fortios.client import FortiOS, FortiOSError
from ..security import decrypt


def client_for(device: Device) -> FortiOS:
    # FMAN_SIM_HTTP=1 lets the bundled simulator run over plain HTTP (tests/demo only).
    scheme = "http" if os.environ.get("FMAN_SIM_HTTP") == "1" else "https"
    return FortiOS(device.host, decrypt(device.api_token_enc), port=device.https_port, vdom=device.vdom,
                   fingerprint=device.tls_fingerprint, scheme=scheme, verify_tls=settings.verify_tls)


async def refresh_status(db: Session, device: Device) -> None:
    try:
        async with client_for(device) as c:
            st = await c.status()
            device.resources = await c.resources()
            if st.get("version"):
                device.version = st["version"].lstrip("v")
            device.build = st.get("build") or device.build
            device.hostname = st.get("hostname") or device.hostname
            device.serial = st.get("serial") or device.serial
            device.status, device.status_detail = "online", ""
            device.last_seen = utcnow()
    except FortiOSError as exc:
        device.status, device.status_detail = "offline", str(exc)
    db.commit()
