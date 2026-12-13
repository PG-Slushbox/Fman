import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import main
from app.fortios.rest import FortiGateREST
from app.services import onboarding, sync
from tests.fake_fortigate import FakeREST


@pytest.fixture
def client():
    with TestClient(main.app) as c:
        r = c.post("/login", data={"username": "admin", "password": "manager-pw"}, follow_redirects=False)
        assert r.status_code == 303
        yield c


@pytest.mark.parametrize("fake_cli", [{"version": "7.6.1"}], indirect=True)
def test_onboard_drift_pull_push(client, fake_cli, monkeypatch):
    rest = FakeREST(fake_cli.api_key, version="7.6.1")
    monkeypatch.setattr(onboarding, "cert_fp_fn", lambda h, p: "ab" * 32)
    monkeypatch.setattr(sync, "rest_factory", lambda d: FortiGateREST(
        d.mgmt_ip, d.https_port, sync.box().decrypt(d.api_token_enc), d.version_tree, d.tls_cert_fp,
        transport=rest.transport()))

    r = client.post("/onboard", data={"mgmt_ip": "127.0.0.1", "ssh_port": fake_cli.port, "username": "admin",
                                      "password": "pw", "name": "branch-01"}, follow_redirects=True)
    assert "Onboarding complete" in r.text, r.text
    assert ("POST", "/api/v2/monitor/system/config/backup") in rest.requests  # 7.6 uses POST
    dev_id = int(re.search(r'href="/devices/(\d+)"', r.text).group(1))

    # Secrets at rest: no plaintext token, no onboarding password anywhere in the database.
    raw = open(main.settings.database_url.removeprefix("sqlite:///"), "rb").read()
    assert fake_cli.api_key.encode() not in raw
    con = sqlite3.connect(main.settings.database_url.removeprefix("sqlite:///"))
    log = con.execute("select log from onboarding_jobs").fetchone()[0]
    assert "pw" not in log.split()

    r = client.post(f"/devices/{dev_id}/drift")
    assert "drift</span>" not in r.text and r.text.count("in sync</span>") == 8

    # Someone edits the FortiGate directly.
    rest.cmdb["firewall/address"].append({"name": "rogue", "type": "fqdn", "fqdn": "evil.example"})
    rest.cmdb["system/dns"]["primary"] = "8.8.8.8"
    r = client.post(f"/devices/{dev_id}/drift")
    assert "rogue" in r.text and "settings differ" in r.text

    # Push stored config back: preview, then apply with deletes.
    r = client.post(f"/devices/{dev_id}/push", data={"delete_extra": "1"})
    assert "Push preview" in r.text and "rogue" in r.text
    client.post(f"/devices/{dev_id}/push", data={"delete_extra": "1", "confirm": "1"})
    assert rest.cmdb["system/dns"]["primary"] == "96.45.45.45"
    assert not any(a["name"] == "rogue" for a in rest.cmdb["firewall/address"])

    # Or accept a change on the device by pulling.
    rest.cmdb["firewall/address"].append({"name": "new-srv", "type": "ipmask", "subnet": "10.0.0.5 255.255.255.255"})
    client.post(f"/devices/{dev_id}/pull")
    r = client.post(f"/devices/{dev_id}/drift")
    assert r.text.count("in sync</span>") == 8


def test_requires_login():
    with TestClient(main.app) as c:
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"


def test_object_library(client):
    client.post("/objects", data={"kind": "address", "name": "srv-net", "value": "10.20.0.0/24"})
    client.post("/objects", data={"kind": "service", "name": "web-alt", "value": "8443", "protocol": "tcp"})
    r = client.get("/objects")
    assert "10.20.0.0 255.255.255.0" in r.text and "tcp 8443" in r.text


def test_reset_password_cli(monkeypatch):
    import io
    from app import manage
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    assert manage.main(["reset-password", "admin", "--password-stdin"]) == 1
    monkeypatch.setattr("sys.stdin", io.StringIO("N3w'Pa$$ #word\n"))
    assert manage.main(["reset-password", "admin", "--password-stdin"]) == 0
    with TestClient(main.app) as c:
        r = c.post("/login", data={"username": "admin", "password": "N3w'Pa$$ #word"}, follow_redirects=False)
        assert r.status_code == 303
        manage.reset_password("admin", "manager-pw")  # put the fixture password back


def test_http_secure_cookie_warning(monkeypatch):
    from dataclasses import replace
    monkeypatch.setattr(main, "settings", replace(main.settings, secure_cookies="true"))
    with TestClient(main.app, base_url="http://testserver") as c:
        assert "FGTMGR_SECURE_COOKIES" in c.get("/login").text


@pytest.mark.parametrize("base", ["http://192.168.230.10:8000", "http://localhost:8000"])
def test_auto_cookies_login_over_http_lan_ip(base, monkeypatch):
    """Default (auto) must let a first-time user log in over plain http on a LAN IP."""
    from dataclasses import replace
    monkeypatch.setattr(main, "settings", replace(main.settings, secure_cookies="auto"))
    with TestClient(main.app, base_url=base) as c:
        r = c.post("/login", data={"username": "admin", "password": "manager-pw"}, follow_redirects=False)
        cookie = r.headers["set-cookie"].lower()
        assert "secure" not in cookie and "samesite=strict" in cookie and "domain=" not in cookie
        assert c.get("/", follow_redirects=False).status_code == 200


def test_auto_cookies_secure_over_https(monkeypatch):
    from dataclasses import replace
    monkeypatch.setattr(main, "settings", replace(main.settings, secure_cookies="auto"))
    with TestClient(main.app, base_url="https://fgtmgr.example") as c:
        r = c.post("/login", data={"username": "admin", "password": "manager-pw"}, follow_redirects=False)
        assert "; secure" in r.headers["set-cookie"].lower()
        assert c.get("/", follow_redirects=False).status_code == 200
