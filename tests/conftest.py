import os
import socket
import sys
import tempfile
from pathlib import Path

import pytest

_tmp = tempfile.mkdtemp(prefix="fman-test-")
os.environ["FMAN_DATA_DIR"] = _tmp
os.environ["FMAN_DRIFT_INTERVAL_MIN"] = "0"
os.environ["FMAN_TRUSTHOST"] = ""
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from simulator.fakegate import FakeGate, RunningGate  # noqa: E402

H = {"X-FMan-Request": "1"}


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def gates():
    started = []

    def make(model="FortiGate-60F", version="7.4.4", hostname=None, **kw):
        g = FakeGate(model=model, version=version, hostname=hostname or f"FGT-{len(started) + 1}", **kw)
        rg = RunningGate(g, free_port(), free_port()).start()
        started.append(rg)
        return rg

    yield make
    for rg in started:
        rg.stop()


@pytest.fixture()
def client():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with TestClient(app) as c:
        r = c.post("/api/auth/setup", json={"username": "admin", "password": "p@ss$word#1"})
        assert r.status_code == 200, r.text
        c.headers.update(H)
        yield c


def onboard(client, rg, name, group_id=None):
    r = client.post("/api/devices/onboard", json={
        "name": name, "host": "127.0.0.1", "ssh_port": rg.ssh_port, "https_port": rg.https_port,
        "username": "admin", "password": "admin123", "group_id": group_id})
    assert r.status_code == 200, r.text
    return r.json()
