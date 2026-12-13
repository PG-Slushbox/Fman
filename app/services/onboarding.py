"""Onboarding wizard back end.

The admin password typed into the wizard is passed straight to the job coroutine and only ever
lives in memory. It is not written to the database, the job log, or the audit log. What we keep
is the generated API token, encrypted with FGTMGR_MASTER_KEY.
"""
from typing import Callable

from ..config import settings
from ..crypto import box
from ..db import SessionLocal
from ..fortios.provision import ProvisionResult, provision_api_admin
from ..fortios.rest import fetch_cert_fingerprint
from ..models import AuditLog, ConfigSnapshot, Device, OnboardingJob, utcnow
from . import sync

# Hooks so tests can swap the real network calls for fakes.
provision_fn: Callable = provision_api_admin
cert_fp_fn: Callable[[str, int], str] = fetch_cert_fingerprint


async def run_onboarding(job_id: int, host: str, ssh_port: int, username: str, password: str,
                         name: str, group_id: int | None, trusthost: str, actor: str) -> None:
    db = SessionLocal()
    job = db.get(OnboardingJob, job_id)

    def log(msg: str) -> None:
        job.log = (job.log + "\n" if job.log else "") + msg
        db.commit()

    try:
        job.state = "running"
        log(f"Connecting to {host} over SSH as {username}")
        result: ProvisionResult = await provision_fn(
            host, ssh_port, username, password, settings.api_user_name,
            trusthost=trusthost or settings.trusthost,
            allow_unsupported=settings.allow_unsupported, log=log,
        )
        password = ""  # drop our reference as soon as SSH is done
        st = result.status

        try:
            cert_fp = cert_fp_fn(host, result.https_port)
        except OSError as exc:
            raise RuntimeError(
                f"The API admin was created, but HTTPS {host}:{result.https_port} is unreachable ({exc}). "
                "Check that HTTPS admin access is allowed on that interface, then rerun the wizard "
                "(it will issue a fresh key).") from exc
        log(f"Pinned HTTPS certificate sha256 {cert_fp[:16]}...")

        device = db.query(Device).filter_by(serial=st.serial).one_or_none() if st.serial else None
        if device is None:
            device = Device(name=name or st.hostname or host)
            db.add(device)
        else:
            log(f"Serial {st.serial} is already managed as '{device.name}'; updating its credentials")
        device.mgmt_ip, device.ssh_port, device.https_port = host, ssh_port, result.https_port
        device.hostname, device.serial, device.model = st.hostname, st.serial, st.model
        device.firmware, device.version_tree, device.multi_vdom = st.firmware, st.version_tree, st.multi_vdom
        device.api_user, device.api_token_enc = result.api_user, box().encrypt(result.api_token)
        device.ssh_host_key_fp, device.tls_cert_fp = result.ssh_host_key_fp, cert_fp
        if group_id:
            device.group_id = group_id
        db.flush()

        with sync.rest_for(device) as api:
            api.system_status()
            log("REST API login with the new token works")
            text = api.backup()
            db.add(ConfigSnapshot(device_id=device.id, reason="onboard", firmware=device.firmware,
                                  backup_text=text, digest=sync.digest(text)))
            sync.store_running(db, device, api.read_managed())
            log("Imported running configuration as the stored baseline")

        device.status, device.last_seen = "online", utcnow()
        job.state, job.device_id, job.finished_at = "done", device.id, utcnow()
        db.add(AuditLog(actor=actor, action="onboard", device_id=device.id,
                        detail=f"{st.model} {st.firmware} {st.serial}"))
        log("Onboarding complete")
    except Exception as exc:  # report every failure to the wizard page
        db.rollback()
        job = db.get(OnboardingJob, job_id)
        job.state, job.finished_at = "failed", utcnow()
        job.log = (job.log + "\n" if job.log else "") + f"FAILED: {exc}"
        db.commit()
    finally:
        db.close()
