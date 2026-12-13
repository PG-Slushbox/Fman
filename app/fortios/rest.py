"""FortiOS REST API client with per-firmware-tree differences kept in one place.

Differences we handle today:
* Auth: always `Authorization: Bearer <token>`. 7.4.5+ and 7.6.1+ reject `access_token=` in the URL
  by default, and 8.0 drops it entirely, so we never use the query form.
* Full backup: GET /api/v2/monitor/system/config/backup on 7.2/7.4; POST on 7.6 (GET returns 405).
* TLS: FortiGates ship self-signed certs. We pin the certificate's SHA-256 fingerprint at onboarding
  and refuse to talk to the device if it changes (re-onboard to accept a new cert).
"""
import hashlib
import ssl
import socket
from urllib.parse import quote
from typing import Any

import httpx

# CMDB paths the manager stores and checks for drift. Shared = may come from group/global library.
MANAGED_PATHS: dict[str, dict] = {
    "firewall/address":        {"scope": "shared", "mkey": "name"},
    "firewall/addrgrp":        {"scope": "shared", "mkey": "name"},
    "firewall.service/custom": {"scope": "shared", "mkey": "name"},
    "firewall.service/group":  {"scope": "shared", "mkey": "name"},
    "firewall/policy":         {"scope": "shared", "mkey": "policyid"},
    "system/interface":        {"scope": "device", "mkey": "name"},
    "system/dns":              {"scope": "device", "mkey": None},   # singleton
    "system/admin":            {"scope": "device", "mkey": "name"},
}

# Keys that change on every read or are metadata, and so must not count as drift.
VOLATILE_KEYS = {"q_origin_key", "$kref", "uuid-idx"}


class FortiAPIError(RuntimeError):
    pass


class CertificateMismatch(FortiAPIError):
    pass


def fetch_cert_fingerprint(host: str, port: int, timeout: float = 10.0) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()


def normalize(value: Any) -> Any:
    """Strip volatile keys recursively so two reads of an unchanged config compare equal."""
    if isinstance(value, dict):
        return {k: normalize(v) for k, v in sorted(value.items()) if k not in VOLATILE_KEYS}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value


class FortiGateREST:
    def __init__(self, host: str, port: int, token: str, version_tree: str, cert_fp: str = "",
                 transport: httpx.BaseTransport | None = None, timeout: float = 30.0):
        self.host, self.port, self.version_tree, self.cert_fp = host, port, version_tree, cert_fp
        self._transport = transport
        self._client = httpx.Client(
            base_url=f"https://{host}:{port}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            verify=False,  # self-signed; trust comes from the pinned fingerprint instead
            timeout=timeout,
            transport=transport,
        )

    def __enter__(self):
        if self.cert_fp and self._transport is None:
            seen = fetch_cert_fingerprint(self.host, self.port)
            if seen != self.cert_fp:
                raise CertificateMismatch(
                    f"TLS certificate on {self.host} changed (pinned {self.cert_fp[:16]}..., now {seen[:16]}...)")
        return self

    def __exit__(self, *exc):
        self._client.close()

    def _request(self, method: str, url: str, **kw) -> httpx.Response:
        r = self._client.request(method, url, **kw)
        if r.status_code == 401:
            raise FortiAPIError("401 Unauthorized: API token rejected or manager IP not in trusthost")
        if r.status_code >= 400:
            raise FortiAPIError(f"{method} {url} -> HTTP {r.status_code}: {r.text[:300]}")
        return r

    # --- monitor -----------------------------------------------------------------
    def system_status(self) -> dict:
        return self._request("GET", "/api/v2/monitor/system/status").json()

    def backup(self) -> str:
        method = "POST" if self.version_tree >= "7.6" else "GET"
        return self._request(method, "/api/v2/monitor/system/config/backup", params={"scope": "global"}).text

    # --- cmdb --------------------------------------------------------------------
    @staticmethod
    def _cmdb_url(path: str, mkey: str | int | None = None) -> str:
        url = f"/api/v2/cmdb/{path}"
        if mkey is not None:
            url += "/" + quote(str(mkey), safe="")
        return url

    def cmdb_get(self, path: str, vdom: str = "root") -> list | dict:
        body = self._request("GET", self._cmdb_url(path), params={"vdom": vdom, "datasource": 0}).json()
        return body.get("results", [])

    def cmdb_put(self, path: str, mkey, data: dict, vdom: str = "root") -> dict:
        return self._request("PUT", self._cmdb_url(path, mkey), params={"vdom": vdom}, json=data).json()

    def cmdb_post(self, path: str, data: dict, vdom: str = "root") -> dict:
        return self._request("POST", self._cmdb_url(path), params={"vdom": vdom}, json=data).json()

    def cmdb_delete(self, path: str, mkey, vdom: str = "root") -> dict:
        return self._request("DELETE", self._cmdb_url(path, mkey), params={"vdom": vdom}).json()

    def read_managed(self) -> dict[str, Any]:
        return {path: normalize(self.cmdb_get(path)) for path in MANAGED_PATHS}
