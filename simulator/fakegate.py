"""A simulated FortiGate for tests and demos: REST API (HTTPS) + SSH CLI.

It imitates only what the manager uses: the CMDB tables in app/fortios/schema.py,
a few monitor endpoints, policy moves, reference checks, and the SSH commands used
by onboarding. It is NOT a faithful FortiOS; real hardware may answer differently.

Run standalone:  python -m simulator.fakegate --model FortiGate-60F --version 7.4.4 \
                     --https-port 8443 --ssh-port 2222 --password admin123
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import datetime as dt
import hashlib
import json
import secrets
import tempfile
import threading
from pathlib import Path
from urllib.parse import unquote

import asyncssh
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

PORTS = {
    "40F": ["wan", "lan1", "lan2", "lan3", "a"],
    "60F": ["wan1", "wan2", "dmz", "internal1", "internal2", "internal3", "internal4", "internal5"],
    "60E": ["wan1", "wan2", "dmz", "internal1", "internal2", "internal3", "internal4", "internal5"],
}

TABLE_KEYS = {  # path -> mkey
    "firewall/address": "name", "firewall/addrgrp": "name", "firewall.service/custom": "name",
    "firewall.service/group": "name", "firewall.schedule/recurring": "name", "antivirus/profile": "name",
    "webfilter/profile": "name", "ips/sensor": "name", "application/list": "name", "firewall/policy": "policyid",
    "system/interface": "name", "system/dns": "", "system/admin": "name", "system/api-user": "name",
}
REFS = {  # path -> attr -> referenced paths
    "firewall/addrgrp": {"member": ["firewall/address", "firewall/addrgrp"]},
    "firewall.service/group": {"member": ["firewall.service/custom", "firewall.service/group"]},
    "firewall/policy": {
        "srcaddr": ["firewall/address", "firewall/addrgrp"], "dstaddr": ["firewall/address", "firewall/addrgrp"],
        "service": ["firewall.service/custom", "firewall.service/group"],
        "srcintf": ["system/interface"], "dstintf": ["system/interface"],
        "av-profile": ["antivirus/profile"], "webfilter-profile": ["webfilter/profile"],
        "ips-sensor": ["ips/sensor"], "application-list": ["application/list"],
    },
}


def _names(v):
    if isinstance(v, str):
        return [v] if v else []
    if isinstance(v, list):
        return [i.get("name") if isinstance(i, dict) else i for i in v]
    return []


def _with_qkey(obj):
    """FortiOS adds q_origin_key to list entries; the manager must ignore it."""
    out = copy.deepcopy(obj)
    for k, v in out.items():
        if isinstance(v, list):
            for item in v:
                if isinstance(item, dict) and "name" in item:
                    item["q_origin_key"] = item["name"]
    return out


class FakeGate:
    def __init__(self, model="FortiGate-60F", version="7.4.4", hostname="FGT-SIM", serial=None,
                 admin_user="admin", admin_password="admin123", build="2662", login_delay=0.0,
                 banner=False):
        self.model, self.version, self.hostname, self.build = model, version, hostname, build
        self.serial = serial or "FGT60FTK" + secrets.token_hex(4).upper()
        self.admin_user, self.admin_password = admin_user, admin_password
        self.login_delay, self.banner = login_delay, banner
        self.tokens: dict[str, str] = {}
        self.requests: list[tuple[str, str]] = []
        self.peer_ip = "192.0.2.10"
        short = model.split("-")[-1]
        ports = PORTS.get(short, PORTS["60F"])
        self.db: dict[str, list[dict]] = {p: [] for p in TABLE_KEYS}
        self.db["system/dns"] = [{"primary": "96.45.45.45", "secondary": "96.45.46.46", "domain": "",
                                  "protocol": "cleartext", "server-hostname": []}]
        for i, p in enumerate(ports):
            self.db["system/interface"].append({
                "name": p, "alias": "", "ip": "0.0.0.0 0.0.0.0", "allowaccess": "", "status": "up",
                "role": "wan" if p.startswith("wan") else "lan", "mode": "dhcp" if p.startswith("wan") else "static",
                "type": "physical", "description": "", "vdom": "root", "mtu": 1500})
        self.db["firewall/address"] = [
            {"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0", "comment": "", "color": 0},
            {"name": "none", "type": "ipmask", "subnet": "0.0.0.0 255.255.255.255", "comment": "", "color": 0}]
        self.db["firewall.service/custom"] = [
            {"name": n, "protocol": "TCP/UDP/SCTP", "tcp-portrange": tp, "udp-portrange": up, "category": "General",
             "comment": "", "color": 0}
            for n, tp, up in (("ALL", "", ""), ("HTTP", "80", ""), ("HTTPS", "443", ""), ("DNS", "53", "53"),
                              ("SSH", "22", ""))]
        self.db["firewall.schedule/recurring"] = [{"name": "always", "day": "sunday monday tuesday wednesday "
                                                  "thursday friday saturday", "start": "00:00", "end": "00:00",
                                                  "color": 0}]
        for path in ("antivirus/profile", "webfilter/profile", "ips/sensor", "application/list"):
            self.db[path] = [{"name": "default", "comment": "", "feature-set": "flow"}]
        self.db["system/admin"] = [{"name": admin_user, "accprofile": "super_admin", "trusthost1": "0.0.0.0 0.0.0.0",
                                    "comments": "", "password": "ENC SH2abc"}]
        self.db["firewall/policy"] = [{
            "policyid": 1, "name": "LAN-to-WAN", "status": "enable",
            "srcintf": [{"name": ports[-1]}], "dstintf": [{"name": ports[0]}],
            "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}],
            "schedule": "always", "action": "accept", "nat": "enable", "logtraffic": "utm",
            "inspection-mode": "flow", "comments": "", "uuid": "x"}]
        self.next_policy = 2

    # ------------------------------------------------------------------ helpers
    def checksum(self) -> str:
        body = json.dumps({k: v for k, v in self.db.items() if k != "system/api-user"}, sort_keys=True, default=str)
        return hashlib.md5(body.encode()).hexdigest()  # noqa: S324 - simulated value only

    def meta(self):
        return {"vdom": "root", "path": "", "name": "", "status": "success", "http_status": 200,
                "serial": self.serial, "version": "v" + self.version, "build": int(self.build)}

    def find(self, path, mkey):
        k = TABLE_KEYS[path]
        for item in self.db[path]:
            if str(item.get(k)) == str(mkey):
                return item
        return None

    def check_refs(self, path, data):
        for attr, targets in REFS.get(path, {}).items():
            for name in _names(data.get(attr)):
                if name == "any" and attr in ("srcintf", "dstintf"):
                    continue
                if not any(self.find(t, name) for t in targets):
                    return f"entry not found in datasource: {attr} {name!r}"
        return ""

    def referenced(self, path, mkey):
        for p, attrs in REFS.items():
            for attr, targets in attrs.items():
                if path in targets:
                    for item in self.db[p]:
                        if str(mkey) in _names(item.get(attr)):
                            return f"{p} {item.get(TABLE_KEYS[p])}"
        return ""

    def split(self, rest: str):
        for path in sorted(TABLE_KEYS, key=len, reverse=True):
            if rest == path:
                return path, None
            if rest.startswith(path + "/"):
                return path, unquote(rest[len(path) + 1:])
        return None, None

    # ------------------------------------------------------------------ REST app
    def app(self) -> FastAPI:
        app = FastAPI()
        gate = self

        def err(status, msg, code=-3):
            body = gate.meta() | {"status": "error", "http_status": status, "error": code, "cli_error": msg}
            return JSONResponse(body, status_code=status)

        @app.middleware("http")
        async def auth(request: Request, call_next):
            tok = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            if tok not in gate.tokens:
                return JSONResponse({"status": "error", "http_status": 401}, status_code=401)
            gate.requests.append((request.method, request.url.path + ("?" + request.url.query if request.url.query else "")))
            return await call_next(request)

        @app.get("/api/v2/monitor/system/status")
        def status():
            return gate.meta() | {"results": {"model_name": "FortiGate", "model_number": gate.model.split("-")[-1],
                                              "model": gate.model, "hostname": gate.hostname}}

        @app.get("/api/v2/monitor/system/ha-checksums")
        def checksums():
            return gate.meta() | {"results": [{"is_manage_primary": 1, "is_root_primary": 1,
                                               "serial_no": gate.serial,
                                               "checksum": {"global": gate.checksum()[:16],
                                                            "root": gate.checksum()[16:],
                                                            "all": gate.checksum()}}]}

        @app.get("/api/v2/monitor/system/resource/usage")
        def usage():
            return gate.meta() | {"results": {"cpu": [{"current": 7}], "mem": [{"current": 54}],
                                              "disk": [{"current": 12}], "session": [{"current": 143}]}}

        @app.get("/api/v2/monitor/system/interface")
        def intf():
            return gate.meta() | {"results": {i["name"]: {"name": i["name"], "link": i["status"] == "up"}
                                              for i in gate.db["system/interface"]}}

        @app.api_route("/api/v2/cmdb/{rest:path}", methods=["GET", "POST", "PUT", "DELETE"])
        async def cmdb(rest: str, request: Request):
            path, mkey = gate.split(rest)
            if path is None:
                return err(404, "path not found", -1)
            k = TABLE_KEYS[path]
            method = request.method
            body = {}
            if method in ("POST", "PUT"):
                try:
                    body = await request.json()
                except ValueError:
                    body = {}
            if method == "GET":
                if k == "":
                    return gate.meta() | {"results": copy.deepcopy(gate.db[path][0])}
                if mkey is None:
                    items = [_with_qkey(i) for i in gate.db[path]]
                    fmt = request.query_params.get("format")
                    if fmt:
                        keep = fmt.split("|")
                        items = [{a: i.get(a) for a in keep} for i in items]
                    return gate.meta() | {"results": items}
                item = gate.find(path, mkey)
                if item is None:
                    return err(404, "entry not found", -3)
                return gate.meta() | {"results": [_with_qkey(item)]}
            if method == "POST":
                if mkey is not None:
                    return err(405, "method not allowed", -1)
                problem = gate.check_refs(path, body)
                if problem:
                    return err(500, problem, -3)
                if k == "policyid":
                    pid = int(body.get("policyid") or 0) or gate.next_policy
                    gate.next_policy = max(gate.next_policy, pid) + 1
                    body["policyid"] = pid
                    if any(p.get("name") == body.get("name") and body.get("name") for p in gate.db[path]):
                        return err(500, "duplicate policy name", -5)
                elif gate.find(path, body.get(k)):
                    return err(500, "entry already exists", -5)
                gate.db[path].append(body)
                return gate.meta() | {"mkey": body.get(k)}
            if method == "PUT":
                if request.query_params.get("action") == "move":
                    lst = gate.db[path]
                    item = gate.find(path, mkey)
                    ref = request.query_params.get("before") or request.query_params.get("after")
                    target = gate.find(path, ref)
                    if item is None or target is None:
                        return err(404, "entry not found", -3)
                    lst.remove(item)
                    idx = lst.index(target) + (0 if request.query_params.get("before") else 1)
                    lst.insert(idx, item)
                    return gate.meta()
                if k == "":
                    gate.db[path][0].update(body)
                    return gate.meta()
                item = gate.find(path, mkey)
                if item is None:
                    return err(404, "entry not found", -3)
                problem = gate.check_refs(path, {**item, **body})
                if problem:
                    return err(500, problem, -3)
                body.pop(k, None)
                item.update(body)
                return gate.meta() | {"mkey": item.get(k)}
            if method == "DELETE":
                item = gate.find(path, mkey)
                if item is None:
                    return err(404, "entry not found", -3)
                used = gate.referenced(path, mkey)
                if used:
                    return err(500, f"entry is used by {used}", -23)
                gate.db[path].remove(item)
                return gate.meta()
            return err(405, "method not allowed", -1)

        return app

    # ------------------------------------------------------------------ SSH CLI
    def cli(self, line: str, ctx: list[str], peer_ip: str) -> str:
        line = line.strip()
        if not line:
            return ""
        if line == "get system status":
            return (f"Version: {self.model} v{self.version},build{self.build},240514 (GA.F)\n"
                    f"Serial-Number: {self.serial}\nHostname: {self.hostname}\nOperation Mode: NAT\n")
        if line == "get system info admin status":
            return ("Index  User name  Login type  Profile  From  Login time\n"
                    f"0      {self.admin_user}  ssh  super_admin  {peer_ip}  2026-12-18 03:00:00\n")
        if line.startswith("execute api-user generate-key"):
            name = line.split()[-1]
            if not self.find("system/api-user", name):
                return "Command fail. Return code -3\n"
            tok = secrets.token_urlsafe(22)[:30]
            for t, n in list(self.tokens.items()):
                if n == name:
                    del self.tokens[t]
            self.tokens[tok] = name
            return (f"New API key: {tok}\nNOTE: The bearer of this API key will be granted all access privileges "
                    "assigned to the api-user.\n")
        if line.startswith("config "):
            ctx.append(line[7:])
            return ""
        if line.startswith("edit ") and ctx and ctx[-1] == "system api-user":
            name = line[5:].strip().strip('"')
            if not self.find("system/api-user", name):
                self.db["system/api-user"].append({"name": name, "trusthost": []})
            ctx.append("api-user:" + name)
            return ""
        if line.startswith("set ipv4-trusthost"):
            for c in ctx:
                if c.startswith("api-user:"):
                    self.find("system/api-user", c[9:])["trusthost"].append(line.split()[2])
            return ""
        if line == "purge":
            return "\x00CONFIRM"
        if line in ("end", "next"):
            if ctx:
                ctx.pop()
            return ""
        return ""

    async def ssh_server(self, port: int, host="127.0.0.1"):
        gate = self
        key = asyncssh.generate_private_key("ssh-ed25519")

        class Server(asyncssh.SSHServer):
            def connection_made(self, conn):
                self.conn = conn

            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return username == gate.admin_user and password == gate.admin_password

        async def handle(process: asyncssh.SSHServerProcess):
            peer = process.get_extra_info("peername")[0]
            ctx: list[str] = []
            if gate.login_delay:
                await asyncio.sleep(gate.login_delay)
            if gate.banner:
                process.stdout.write("Authorized use only.\r\n(Press 'a' to accept):")
                while (await process.stdin.read(1)) != "a":
                    pass
                process.stdout.write("\r\n")
            process.stdout.write(f"{gate.hostname} # ")
            try:
                async for line in process.stdin:
                    out = gate.cli(line, ctx, peer)
                    if out == "\x00CONFIRM":
                        process.stdout.write("purge\r\nThis operation will clear all table!\r\n"
                                             "Do you want to continue? (y/n) \x1b[K")
                        answer = (await process.stdin.readline()).strip()
                        process.stdout.write(answer + "\r\n")
                        if answer == "y":
                            for c in ctx:
                                if c.startswith("api-user:"):
                                    gate.find("system/api-user", c[9:])["trusthost"] = []
                        prompt = f"{gate.hostname} ({ctx[-1].split(':')[0].split()[-1]}) # " if ctx else f"{gate.hostname} # "
                        process.stdout.write(prompt)
                        continue
                    if line.strip() == "exit":
                        break
                    process.stdout.write(line.rstrip("\n") + "\r\n" + out.replace("\n", "\r\n"))
                    prompt = f"{gate.hostname} ({ctx[-1].split(':')[0].split()[-1]}) # " if ctx else f"{gate.hostname} # "
                    process.stdout.write(prompt)
            except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
                pass
            process.exit(0)

        return await asyncssh.create_server(Server, host, port, server_host_keys=[key], process_factory=handle,
                                            line_editor=False)


def self_signed(directory: Path) -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FGT-SIM")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650)).sign(key, hashes.SHA256()))
    kp, cp = directory / "key.pem", directory / "cert.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(kp), str(cp)


class RunningGate:
    """Runs a FakeGate's HTTPS and SSH servers on a background thread (for tests)."""

    def __init__(self, gate: FakeGate, https_port: int, ssh_port: int, host="127.0.0.1"):
        self.gate, self.https_port, self.ssh_port, self.host = gate, https_port, ssh_port, host
        self._tmp = tempfile.TemporaryDirectory()
        self.keyfile, self.certfile = self_signed(Path(self._tmp.name))
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self._ready = threading.Event()

    def _run(self):
        asyncio.set_event_loop(self.loop)
        config = uvicorn.Config(self.gate.app(), host=self.host, port=self.https_port, log_level="warning",
                                ssl_keyfile=self.keyfile, ssl_certfile=self.certfile)
        self.server = uvicorn.Server(config)

        async def main():
            await self.gate.ssh_server(self.ssh_port, self.host)
            task = asyncio.create_task(self.server.serve())
            while not self.server.started:
                await asyncio.sleep(0.05)
            self._ready.set()
            await task

        self.loop.run_until_complete(main())

    def start(self):
        self.thread.start()
        if not self._ready.wait(15):
            raise RuntimeError("simulator did not start")
        return self

    def stop(self):
        self.server.should_exit = True
        self.thread.join(5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="FortiGate-60F")
    ap.add_argument("--version", default="7.4.4")
    ap.add_argument("--hostname", default="FGT-SIM")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--ssh-port", type=int, default=2222)
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default="admin123")
    a = ap.parse_args()
    gate = FakeGate(model=a.model, version=a.version, hostname=a.hostname, admin_user=a.user,
                    admin_password=a.password)
    rg = RunningGate(gate, a.https_port, a.ssh_port, host=a.host)
    print(f"Simulated {a.model} v{a.version}: HTTPS {a.host}:{a.https_port}, SSH {a.host}:{a.ssh_port} "
          f"(user {a.user})", flush=True)
    rg._run()


if __name__ == "__main__":
    main()
