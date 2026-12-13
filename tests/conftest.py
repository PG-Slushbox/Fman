import asyncio
import os
import sys
import tempfile
import threading
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
os.environ.update({
    "DATABASE_URL": f"sqlite:///{_db.name}",
    "FGTMGR_MASTER_KEY": Fernet.generate_key().decode(),
    "FGTMGR_SESSION_SECRET": "test-secret",
    "FGTMGR_ADMIN_PASSWORD": "manager-pw",
    "FGTMGR_SECURE_COOKIES": "false",
})

import pytest  # noqa: E402

from tests.fake_fortigate import FakeCLI  # noqa: E402


class LoopThread:
    """Runs an asyncio loop in a thread so the fake SSH server outlives each test's own loop."""
    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.t = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.t.start()

    def run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(15)


@pytest.fixture(scope="session")
def loop_thread():
    lt = LoopThread()
    yield lt
    lt.loop.call_soon_threadsafe(lt.loop.stop)


@pytest.fixture
def fake_cli(loop_thread, request):
    kwargs = getattr(request, "param", {})
    cli = loop_thread.run(FakeCLI(**kwargs).start())
    yield cli
    loop_thread.run(cli.stop())
