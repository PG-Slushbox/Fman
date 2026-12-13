"""Interactive FortiOS CLI over SSH, used only by the onboarding wizard.

FortiOS does not run an ordinary shell, so we open an interactive session, wait for the
`HOSTNAME # ` prompt after each line, and answer the few prompts that can appear on login
(post-login banner, paging). Errors such as "Command fail" or "parse error" raise CLIError.
"""
import asyncio
import re

import asyncssh

PROMPT_RE = re.compile(r"(?:^|\n)[\w\-.]+ (?:\([^)\n]+\) )?[#$] ?$")
MORE_RE = re.compile(r"--More--\s*$")
BANNER_YN_RE = re.compile(r"\(y/n\)\s*$", re.I)
BANNER_ACCEPT_RE = re.compile(r"press 'a' to accept[^\n]*$", re.I)
FORCED_PW_RE = re.compile(r"(new password|forced to change)", re.I)
ERROR_RE = re.compile(r"(Command fail\.|command parse error|value parse error|Unknown action|entry not found)", re.I)


class CLIError(RuntimeError):
    pass


class FortiSSH:
    def __init__(self, host: str, port: int, username: str, password: str, timeout: float = 20.0):
        self.host, self.port, self.username, self.password = host, port, username, password
        self.timeout = timeout
        self.conn: asyncssh.SSHClientConnection | None = None
        self.proc = None
        self.host_key_fp = ""
        self.local_ip = ""

    async def __aenter__(self):
        # Host key is trust-on-first-use: we record its fingerprint and pin it on the Device.
        self.conn = await asyncio.wait_for(
            asyncssh.connect(
                self.host, port=self.port, username=self.username, password=self.password,
                known_hosts=None, client_keys=None, agent_path=None,
                preferred_auth=("keyboard-interactive", "password"),
            ),
            timeout=self.timeout,
        )
        key = self.conn.get_server_host_key()
        self.host_key_fp = key.get_fingerprint("sha256") if key else ""
        sock = self.conn.get_extra_info("sockname")
        self.local_ip = sock[0] if sock else ""
        self.proc = await self.conn.create_process(term_type="vt100", term_size=(511, 200), encoding="utf-8")
        await self._read_until_prompt(handle_login=True)
        return self

    async def __aexit__(self, *exc):
        try:
            if self.proc:
                self.proc.stdin.write("exit\n")
        except Exception:
            pass
        if self.conn:
            self.conn.close()
            await self.conn.wait_closed()

    async def _read_until_prompt(self, handle_login: bool = False) -> str:
        buf = ""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise CLIError(f"Timed out waiting for the FortiGate prompt. Last output: {buf[-300:]!r}")
            try:
                chunk = await asyncio.wait_for(self.proc.stdout.read(4096), timeout=remaining)
            except asyncio.TimeoutError:
                continue
            if chunk == "":
                raise CLIError("SSH session closed by the FortiGate. Last output: " + buf[-300:])
            buf += chunk.replace("\r", "")
            if MORE_RE.search(buf):
                buf = MORE_RE.sub("", buf)
                self.proc.stdin.write(" ")
                continue
            if handle_login:
                if FORCED_PW_RE.search(buf):
                    raise CLIError("The FortiGate requires this admin to change its password. "
                                   "Log in once by hand, set a password, then rerun the wizard.")
                if BANNER_ACCEPT_RE.search(buf):
                    self.proc.stdin.write("a")
                    buf = ""
                    continue
                if BANNER_YN_RE.search(buf):
                    self.proc.stdin.write("y\n")
                    buf = ""
                    continue
            if PROMPT_RE.search(buf):
                return buf

    async def run(self, command: str, check: bool = True) -> str:
        """Send one CLI line and return its output with the echo and trailing prompt removed."""
        self.proc.stdin.write(command + "\n")
        out = await self._read_until_prompt()
        lines = out.split("\n")
        if lines and lines[0].strip().endswith(command.strip()):
            lines = lines[1:]
        if lines and PROMPT_RE.search("\n" + lines[-1]):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
        if check and ERROR_RE.search(text):
            raise CLIError(f"FortiGate rejected `{command.strip()}`: {text}")
        return text

    async def run_block(self, block: str) -> list[str]:
        return [await self.run(line) for line in block.strip().splitlines() if line.strip()]
