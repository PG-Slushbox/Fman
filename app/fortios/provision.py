"""SSH provisioning of the manager's REST API admin on a FortiGate.

Steps (all over one SSH session with the admin credentials typed into the wizard):
  1. `get system status`            -> model, firmware, serial, hostname, VDOM mode
  2. `config global` (multi-VDOM only)
  3. `get system global | grep admin-sport` -> HTTPS admin port for the REST API
  4. `config system api-user` ...   -> api-user with accprofile super_admin, trusthost = manager IP
  5. `execute api-user generate-key <name>` -> bearer token (shown once)

super_admin is set from the CLI because the GUI does not offer it for REST API admins; it is the
only profile that can manage everything, including local admins, which the spec requires.
"""
import ipaddress
import re
from dataclasses import dataclass

from .ssh_cli import CLIError, FortiSSH

SUPPORTED_MODEL_RE = re.compile(r"^Forti(?:Gate|WiFi)-(60E|60F|40F)\b", re.I)
SUPPORTED_TREES = {"7.2", "7.4", "7.6"}
API_KEY_RE = re.compile(r"New API key:\s*(\S+)")


@dataclass
class SystemStatus:
    model: str
    firmware: str
    version_tree: str
    serial: str
    hostname: str
    multi_vdom: bool

    @property
    def model_supported(self) -> bool:
        return bool(SUPPORTED_MODEL_RE.match(self.model))

    @property
    def tree_supported(self) -> bool:
        return self.version_tree in SUPPORTED_TREES


@dataclass
class ProvisionResult:
    status: SystemStatus
    api_user: str
    api_token: str
    https_port: int
    ssh_host_key_fp: str
    trusthost: str


def parse_system_status(text: str) -> SystemStatus:
    fields = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip().lower()] = v.strip()
    version = fields.get("version", "")
    m = re.match(r"(\S+)\s+v(\d+)\.(\d+)\.(\d+)(?:,build(\d+))?", version)
    if not m:
        raise CLIError(f"Could not read the firmware version from `get system status`: {version!r}")
    model = m.group(1)
    firmware = f"v{m.group(2)}.{m.group(3)}.{m.group(4)}" + (f" build{m.group(5)}" if m.group(5) else "")
    vdom = fields.get("virtual domain configuration", "disable").lower()
    return SystemStatus(
        model=model,
        firmware=firmware,
        version_tree=f"{m.group(2)}.{m.group(3)}",
        serial=fields.get("serial-number", ""),
        hostname=fields.get("hostname", ""),
        multi_vdom=vdom in {"multiple", "split-task", "enable"},
    )


def trusthost_cli(value: str) -> str:
    """'10.1.1.5' or '10.1.1.0/24' -> '10.1.1.5 255.255.255.255' for ipv4-trusthost."""
    net = ipaddress.ip_network(value if "/" in value else f"{value}/32", strict=False)
    if net.version != 4:
        raise ValueError("Only IPv4 trusted hosts are supported for now")
    return f"{net.network_address} {net.netmask}"


def api_user_block(name: str, trusthost: str) -> str:
    return f"""
config system api-user
edit "{name}"
set comments "Created by FortiGate Manager onboarding"
set accprofile "super_admin"
set vdom "root"
config trusthost
edit 1
set ipv4-trusthost {trusthost_cli(trusthost)}
next
end
next
end
"""


IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


async def detect_source_ip(cli: FortiSSH, username: str) -> str:
    """Ask the FortiGate which IP our SSH session comes from (correct through Docker NAT).

    `get system info admin status` lists logged-in admins with their source address. If several
    SSH sessions for this user come from different IPs we cannot tell which is ours, so return ''.
    """
    out = await cli.run("get system info admin status", check=False)
    ips = set()
    for line in out.splitlines():
        if username in line and "ssh" in line.lower():
            ips.update(IPV4_RE.findall(line))
    return ips.pop() if len(ips) == 1 else ""


async def provision_api_admin(
    host: str, ssh_port: int, username: str, password: str, api_user: str,
    trusthost: str = "", allow_unsupported: bool = False, log=print,
) -> ProvisionResult:
    async with FortiSSH(host, ssh_port, username, password) as cli:
        log(f"SSH connected to {host}:{ssh_port}. Host key {cli.host_key_fp}")
        status = parse_system_status(await cli.run("get system status"))
        log(f"Found {status.model} {status.firmware} serial {status.serial} ({status.hostname})")
        if not allow_unsupported:
            if not status.model_supported:
                raise CLIError(f"{status.model} is not a supported model (60E, 60F, 40F)")
            if not status.tree_supported:
                raise CLIError(f"Firmware {status.firmware} is not on a supported tree (7.2, 7.4, 7.6)")

        if status.multi_vdom:
            log("Multi-VDOM mode: entering config global")
            await cli.run("config global")

        port_out = await cli.run("get system global | grep admin-sport", check=False)
        pm = re.search(r"admin-sport\s*:\s*(\d+)", port_out)
        https_port = int(pm.group(1)) if pm else 443
        log(f"HTTPS admin port is {https_port}")

        trust = trusthost or await detect_source_ip(cli, username) or cli.local_ip
        if not trust:
            raise CLIError("Could not work out the manager's source IP; set FGTMGR_TRUSTHOST")
        log(f"Creating REST API admin '{api_user}' (super_admin), trusted host {trust}")
        await cli.run_block(api_user_block(api_user, trust))

        out = await cli.run(f'execute api-user generate-key "{api_user}"')
        km = API_KEY_RE.search(out)
        if not km:
            raise CLIError("generate-key did not return a key: " + out[:300])
        log("API key generated")

        if status.multi_vdom:
            await cli.run("end")

        return ProvisionResult(status, api_user, km.group(1), https_port, cli.host_key_fp, trust)
