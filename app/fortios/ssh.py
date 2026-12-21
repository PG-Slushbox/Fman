"""Onboarding over SSH: create the REST API admin and generate its token.

The admin password typed into the wizard is used only for this SSH session and is
never stored. The SSH host key is recorded so later sessions can be checked.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass

from .. import __version__

import asyncssh

PROMPT = re.compile(r"(?m)^[^\r\n]*?[#$] ?$")
CONFIRM = re.compile(r"\(\s*y\s*/\s*n\s*\)\s*[:?]?\s*$", re.I)
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|[\x00-\x08\x0b\x0c\x0e-\x1f]")
BANNER_ACCEPT = re.compile(r"\(Press 'a' to accept\)|Press 'a' to accept", re.I)
# Commands whose "Do you want to continue? (y/n)" question onboarding answers "y".
# "purge" here only ever runs inside the fman-api user's own trusthost table.
CONFIRM_OK = ("purge",)
ERROR_MARKERS = ("Command fail", "command parse error", "Unknown action", "entry not found",
                 "Permission denied", "value parse error")


class OnboardError(Exception):
    pass


@dataclass
class OnboardResult:
    api_token: str
    host_key: str
    hostname: str
    model: str
    serial: str
    version: str
    build: str
    trusthost: str
    transcript: str


def parse_status(text: str) -> dict:
    out = {"hostname": "", "model": "", "serial": "", "version": "", "build": ""}
    m = re.search(r"Version:\s*(\S+?)\s+v(\d+\.\d+\.\d+),build(\d+)", text)
    if m:
        out["model"], out["version"], out["build"] = m.group(1), m.group(2), m.group(3)
    m = re.search(r"Serial-Number:\s*(\S+)", text)
    if m:
        out["serial"] = m.group(1)
    m = re.search(r"Hostname:\s*(\S+)", text)
    if m:
        out["hostname"] = m.group(1)
    return out


def parse_admin_sessions(text: str, username: str) -> str:
    """Find our own source IP in ``get system info admin status`` output."""
    for line in text.splitlines():
        if username in line and ("ssh" in line.lower() or "SSH" in line):
            for tok in re.findall(r"\d+\.\d+\.\d+\.\d+", line):
                try:
                    ip = ipaddress.ip_address(tok)
                except ValueError:
                    continue
                if not ip.is_unspecified:
                    return tok
    return ""


class CLI:
    def __init__(self, proc, timeout: float = 30):
        self.proc = proc
        self.timeout = timeout
        self.transcript = []

    async def read_prompt(self, timeout: float | None = None, on_confirm: str | None = None) -> str:
        """Read until the CLI prompt. A (y/n) question is answered with on_confirm;
        without one it is answered "n" (nothing changes) and onboarding stops."""
        timeout = timeout or self.timeout
        buf = ""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise OnboardError(f"[FMan {__version__}] no CLI prompt from the FortiGate after {timeout:.0f}s. Last output: "
                                   + (buf.strip()[-300:] or "(nothing)")
                                   + ". If the FortiGate is just slow, raise FMAN_SSH_TIMEOUT / FMAN_SSH_COMMAND_TIMEOUT.")
            try:
                chunk = await asyncio.wait_for(self.proc.stdout.read(4096), remaining)
            except asyncio.TimeoutError:
                continue
            if not chunk:
                raise OnboardError("SSH session closed by the FortiGate. Last output: " + buf[-300:])
            buf += ANSI.sub("", chunk).replace("\r", "")
            if "--More--" in buf[-20:]:
                self.proc.stdin.write(" ")
                continue
            if BANNER_ACCEPT.search(buf[-80:]):  # post-login disclaimer banner
                self.proc.stdin.write("a")
                buf = buf.replace("Press 'a' to accept", "")
                continue
            if CONFIRM.search(buf[-120:]):
                if on_confirm:
                    self.proc.stdin.write(on_confirm + "\n")
                    self.transcript.append(buf)
                    buf = ""
                    on_confirm = None  # answer once
                    continue
                self.proc.stdin.write("n\n")
                raise OnboardError(f"[FMan {__version__}] the FortiGate asked an unexpected question, answered no: " + buf.strip()[-300:])
            if PROMPT.search(buf.rstrip("\r\n ") + " ") or buf.rstrip().endswith(("#", "$")):
                self.transcript.append(buf)
                return buf

    async def run(self, line: str, check: bool = True) -> str:
        self.proc.stdin.write(line + "\n")
        confirm = "y" if line.strip() in CONFIRM_OK else None
        out = await self.read_prompt(on_confirm=confirm)
        if check and any(mark.lower() in out.lower() for mark in ERROR_MARKERS):
            raise OnboardError(f"FortiGate rejected `{line.strip()}`: {out.strip()[-300:]}")
        return out


def provision_commands(api_user: str, trusthost: str, vdom: str) -> list[str]:
    return [
        "config system api-user",
        f'edit "{api_user}"',
        'set comments "Created by FMan manager"',
        'set accprofile "super_admin"',
        f'set vdom "{vdom}"',
        "config trusthost",
        "purge",
        "edit 1",
        f"set ipv4-trusthost {trusthost} 255.255.255.255",
        "next",
        "end",
        "next",
        "end",
    ]


async def onboard(host: str, port: int, username: str, password: str, *, api_user: str,
                  trusthost: str = "", vdom: str = "root", timeout: float = 60,
                  command_timeout: float = 30) -> OnboardResult:
    """timeout covers connecting, logging in and the first prompt (some FortiGates
    pause for a long time at login); command_timeout covers each later command."""
    try:
        conn = await asyncio.wait_for(
            asyncssh.connect(host, port=port, username=username, password=password, known_hosts=None,
                             client_keys=None, preferred_auth="password,keyboard-interactive"),
            timeout)
    except asyncssh.PermissionDenied as exc:
        raise OnboardError("SSH login failed: wrong username or password.") from exc
    except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
        raise OnboardError(f"cannot open SSH to {host}:{port}: {exc}") from exc

    async with conn:
        host_key = conn.get_server_host_key()
        host_key_txt = host_key.export_public_key().decode().strip() if host_key else ""
        proc = await conn.create_process(term_type="vt100", term_size=(200, 50), encoding="utf-8")
        cli = CLI(proc, timeout=command_timeout)
        await cli.read_prompt(timeout)
        await cli.run("config system console", check=False)
        await cli.run("set output standard", check=False)
        await cli.run("end", check=False)
        status = parse_status(await cli.run("get system status", check=False))
        if not status["version"]:
            raise OnboardError("could not read `get system status`; is this a FortiGate?")

        if not trusthost:
            trusthost = parse_admin_sessions(await cli.run("get system info admin status", check=False), username)
        if not trusthost:
            raise OnboardError(
                "could not work out the manager's IP address as the FortiGate sees it. "
                "Enter it in the 'Manager IP' field (or set FMAN_TRUSTHOST).")
        try:
            ipaddress.ip_address(trusthost)
        except ValueError as exc:
            raise OnboardError(f"manager IP {trusthost!r} is not an IP address") from exc

        for line in provision_commands(api_user, trusthost, vdom):
            await cli.run(line)
        out = await cli.run(f"execute api-user generate-key {api_user}")
        m = re.search(r"New API key:\s*(\S+)", out)
        if not m:
            raise OnboardError("FortiGate did not return an API key: " + out.strip()[-300:])
        proc.stdin.write("exit\n")
        proc.close()

    return OnboardResult(api_token=m.group(1), host_key=host_key_txt, trusthost=trusthost,
                         transcript="".join(cli.transcript), **status)
