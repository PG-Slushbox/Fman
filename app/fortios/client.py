"""Small async client for the FortiOS REST API (7.2, 7.4, 7.6).

Authentication is always the ``Authorization: Bearer`` header: passing the token in
the URL is off by default on newer builds. FortiGates use self-signed certificates,
so instead of CA validation the certificate's SHA-256 fingerprint is pinned at
onboarding and checked before each session (trust on first use).
"""
from __future__ import annotations

import asyncio
import hashlib
import ssl
from typing import Any
from urllib.parse import quote

import httpx

from .schema import Table


class FortiOSError(Exception):
    def __init__(self, message: str, status: int | None = None, payload: Any = None):
        super().__init__(message)
        self.status = status
        self.payload = payload


async def fetch_cert_fingerprint(host: str, port: int, timeout: float = 10) -> str:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ctx), timeout)
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        return hashlib.sha256(der).hexdigest()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass


class FortiOS:
    def __init__(self, host: str, token: str, port: int = 443, vdom: str = "root",
                 fingerprint: str = "", scheme: str = "https", verify_tls: bool = False, timeout: float = 20):
        self.host, self.port, self.vdom, self.scheme = host, port, vdom, scheme
        self.fingerprint = fingerprint
        self.base = f"{scheme}://{host}:{port}/api/v2"
        self._client = httpx.AsyncClient(
            verify=verify_tls, timeout=timeout,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        self._pinned_ok = not fingerprint or scheme != "https"
        self.last_meta: dict = {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def close(self):
        await self._client.aclose()

    async def _check_pin(self):
        if self._pinned_ok:
            return
        actual = await fetch_cert_fingerprint(self.host, self.port)
        if actual != self.fingerprint:
            raise FortiOSError(
                "TLS certificate changed since onboarding (pinned fingerprint mismatch). "
                "If the certificate was replaced on purpose, re-pin it from the device page.")
        self._pinned_ok = True

    async def request(self, method: str, path: str, params: dict | None = None, json: Any = None) -> dict:
        await self._check_pin()
        p = {"vdom": self.vdom}
        if params:
            p.update(params)
        try:
            r = await self._client.request(method, f"{self.base}/{path}", params=p, json=json)
        except httpx.HTTPError as exc:
            raise FortiOSError(f"cannot reach {self.host}:{self.port}: {exc}") from exc
        try:
            body = r.json()
        except ValueError:
            body = {"raw": r.text[:500]}
        if isinstance(body, dict):
            self.last_meta = {k: body.get(k) for k in ("version", "build", "serial") if k in body}
        if r.status_code >= 400 or (isinstance(body, dict) and body.get("status") == "error"):
            msg = body.get("cli_error") or body.get("error") or r.reason_phrase if isinstance(body, dict) else r.text
            raise FortiOSError(f"{method} {path}: HTTP {r.status_code} {msg}", r.status_code, body)
        return body

    # --- CMDB helpers -----------------------------------------------------------------
    @staticmethod
    def _url(t: Table, mkey: str | None = None) -> str:
        url = f"cmdb/{t.path}"
        if mkey not in (None, "") and not t.singleton:
            url += "/" + quote(str(mkey), safe="")
        return url

    async def list_table(self, t: Table) -> list[dict]:
        body = await self.request("GET", self._url(t))
        res = body.get("results", [])
        if isinstance(res, dict):
            return [res]
        return res

    async def get_object(self, t: Table, mkey: str) -> dict | None:
        try:
            body = await self.request("GET", self._url(t, mkey))
        except FortiOSError as exc:
            if exc.status == 404:
                return None
            raise
        res = body.get("results")
        if isinstance(res, list):
            return res[0] if res else None
        return res

    async def create(self, t: Table, data: dict) -> str:
        body = await self.request("POST", self._url(t), json=data)
        mkey = body.get("mkey")
        if mkey in (None, "") and t.mkey:
            mkey = data.get(t.mkey, "")
        return str(mkey)

    async def update(self, t: Table, mkey: str, data: dict) -> None:
        await self.request("PUT", self._url(t, mkey), json=data)

    async def delete(self, t: Table, mkey: str) -> None:
        await self.request("DELETE", self._url(t, mkey))

    async def move_policy(self, policyid: str, *, before: str | None = None, after: str | None = None) -> None:
        params = {"action": "move"}
        if before:
            params["before"] = str(before)
        else:
            params["after"] = str(after)
        await self.request("PUT", f"cmdb/firewall/policy/{policyid}", params=params)

    async def policy_order(self) -> list[str]:
        body = await self.request("GET", "cmdb/firewall/policy", params={"format": "policyid|name"})
        return [str(p["policyid"]) for p in body.get("results", [])]

    # --- Monitor helpers --------------------------------------------------------------
    async def status(self) -> dict:
        body = await self.request("GET", "monitor/system/status")
        res = body.get("results") or {}
        return {
            "version": body.get("version", ""), "build": str(body.get("build", "")),
            "serial": body.get("serial", ""), "hostname": res.get("hostname", ""),
            "model": res.get("model_name", "") + (("-" + res["model_number"]) if res.get("model_number") else ""),
        }

    async def checksum(self) -> str:
        """Overall config checksum; works on standalone units too."""
        body = await self.request("GET", "monitor/system/ha-checksums")
        res = body.get("results")
        items = res if isinstance(res, list) else [res] if res else []
        for item in items:
            cs = (item or {}).get("checksum") or {}
            if isinstance(cs, dict) and cs.get("all"):
                return str(cs["all"])
        return ""

    async def resources(self) -> dict:
        out: dict = {}
        try:
            body = await self.request("GET", "monitor/system/resource/usage", params={"interval": "1-min"})
            res = body.get("results", {})
            for k in ("cpu", "mem", "disk", "session"):
                v = res.get(k)
                if isinstance(v, list) and v:
                    out[k] = v[0].get("current")
        except FortiOSError:
            pass
        return out

    async def interface_status(self) -> dict:
        try:
            body = await self.request("GET", "monitor/system/interface")
            return body.get("results", {}) or {}
        except FortiOSError:
            return {}
