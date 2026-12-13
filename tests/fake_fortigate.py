"""A small fake FortiGate: an SSH CLI (asyncssh server) and a REST API (httpx MockTransport).

It is not a FortiOS emulator. It answers the commands the onboarding wizard sends with output
shaped like FortiOS 7.x, and keeps a tiny in-memory CMDB for the sync tests.
"""
import asyncio
import copy
import json
from urllib.parse import unquote

import asyncssh
import httpx

STATUS = """Version: FortiGate-60F v{ver},build2662,240514 (GA.F)
Security Level: 2
Firmware Signature: certified
Virus-DB: 1.00000(2018-04-09 18:07)
Serial-Number: FGT60FTK21000001
BIOS version: 05000024
System Part-Number: P24264-04
Log hard disk: Not available
Hostname: BRANCH-01
Private Encryption: Disable
Operation Mode: NAT
Current virtual domain: root
Max number of virtual domains: 10
Virtual domains status: 1 in NAT mode, 0 in TP mode
Virtual domain configuration: {vdom}
FIPS-CC mode: disable
Current HA mode: standalone
System time: Sat Dec 13 02:30:00 2026
Last reboot reason: power cycle"""


cli_bind = "127.0.0.1"


class FakeCLI:
    def __init__(self, version="7.4.4", vdom="disable", password="pw", source_ip="10.9.9.9"):
        self.version, self.vdom, self.password, self.source_ip = version, vdom, password, source_ip
        self.commands: list[str] = []
        self.api_key = "fake0123456789abcdefapikey"
        self.server = None
        self.port = None

    async def start(self):
        key = asyncssh.generate_private_key("ssh-ed25519")
        cli = self

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return password == cli.password

        self.server = await asyncssh.create_server(Server, cli_bind, 0, server_host_keys=[key],
                                                   process_factory=self._session)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()

    async def _session(self, proc: asyncssh.SSHServerProcess):
        stack: list[str] = []

        def prompt():
            ctx = f" ({stack[-1]})" if stack else ""
            proc.stdout.write(f"\r\nBRANCH-01{ctx} # ")

        prompt()
        try:
            while True:
                line = await proc.stdin.readline()
                if not line:
                    break
                cmd = line.strip()
                if not cmd:
                    prompt()
                    continue
                self.commands.append(cmd)
                out = ""
                if cmd == "exit":
                    break
                if cmd == "get system status":
                    out = STATUS.format(ver=self.version, vdom=self.vdom)
                elif cmd.startswith("get system global"):
                    out = "admin-sport         : 8443"
                elif cmd == "get system info admin status":
                    out = ("INDEX  USERNAME  TYPE  FROM  TIME\n"
                           f"0      admin     ssh   {self.source_ip}   Sat Dec 13 02:30:00 2026")
                elif cmd.startswith("execute api-user generate-key"):
                    out = (f"New API key: {self.api_key}\n\n"
                           "NOTE: The bearer of this API key will be granted all access privileges "
                           "assigned to the api-user.")
                elif cmd == "config global":
                    stack.append("global")
                elif cmd.startswith("config "):
                    stack.append(cmd.split()[-1])
                elif cmd.startswith("edit "):
                    stack.append(cmd.split(None, 1)[1].strip('"'))
                elif cmd in ("next", "end"):
                    if stack:
                        stack.pop()
                elif cmd.startswith(("set ", "unset ")):
                    pass
                else:
                    out = "command parse error before '" + cmd.split()[0] + "'\nCommand fail. Return code -61"
                if out:
                    proc.stdout.write("\r\n" + out.replace("\n", "\r\n"))
                prompt()
        except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged, asyncio.IncompleteReadError):
            pass
        proc.exit(0)


class FakeREST:
    """In-memory CMDB served through httpx.MockTransport."""

    def __init__(self, token: str, version: str = "7.4.4"):
        self.token, self.version = token, version
        self.cmdb = {
            "firewall/address": [{"name": "all", "type": "ipmask", "subnet": "0.0.0.0 0.0.0.0", "q_origin_key": "all"}],
            "firewall/addrgrp": [],
            "firewall.service/custom": [{"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443"}],
            "firewall.service/group": [],
            "firewall/policy": [{"policyid": 1, "name": "lan-out", "srcintf": [{"name": "lan"}],
                                 "dstintf": [{"name": "wan1"}], "action": "accept"}],
            "system/interface": [{"name": "wan1", "ip": "203.0.113.2 255.255.255.0"}],
            "system/dns": {"primary": "96.45.45.45", "secondary": "96.45.46.46"},
            "system/admin": [{"name": "admin", "accprofile": "super_admin"}],
        }
        self.requests: list[tuple[str, str]] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def handle(self, req: httpx.Request) -> httpx.Response:
        self.requests.append((req.method, req.url.path))
        if req.headers.get("authorization") != f"Bearer {self.token}":
            return httpx.Response(401, json={"http_status": 401})
        path = req.url.path
        if path == "/api/v2/monitor/system/status":
            return httpx.Response(200, json={"status": "success", "version": "v" + self.version})
        if path == "/api/v2/monitor/system/config/backup":
            want = "POST" if self.version >= "7.6" else "GET"
            if req.method != want:
                return httpx.Response(405)
            return httpx.Response(200, text="#config-version=FGT60F-%s\nconfig system global\nend\n" % self.version)
        if path.startswith("/api/v2/cmdb/"):
            rest = path[len("/api/v2/cmdb/"):]
            parts = rest.split("/")
            table, mkey = "/".join(parts[:2]), (unquote("/".join(parts[2:])) or None)
            if table not in self.cmdb:
                return httpx.Response(404)
            data = self.cmdb[table]
            key = "policyid" if table == "firewall/policy" else "name"
            if req.method == "GET":
                return httpx.Response(200, json={"status": "success", "results": copy.deepcopy(data)})
            body = json.loads(req.content or b"{}")
            if isinstance(data, dict):  # singleton
                data.update(body)
                return httpx.Response(200, json={"status": "success"})
            if req.method == "POST":
                data.append(body)
            elif req.method == "PUT":
                for i, e in enumerate(data):
                    if str(e.get(key)) == mkey:
                        data[i] = {**body, key: e[key]}
            elif req.method == "DELETE":
                self.cmdb[table] = [e for e in data if str(e.get(key)) != mkey]
            return httpx.Response(200, json={"status": "success"})
        return httpx.Response(404)
