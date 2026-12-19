"""End-to-end tests against simulated FortiGates (not real hardware)."""
from conftest import onboard

from app.fortios import capabilities as caps
from app.services.render import to_ip_mask


def test_auth_setup_once_and_csrf(client):
    assert client.get("/api/auth/state").json()["setup_needed"] is False
    assert client.post("/api/auth/setup", json={"username": "x", "password": "12345678"}).status_code == 409
    # state-changing call without the CSRF header is refused
    r = client.post("/api/groups", json={"name": "g"}, headers={"X-FMan-Request": ""})
    assert r.status_code == 403
    client.post("/api/auth/logout")
    client.cookies.clear()
    assert client.get("/api/devices").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "p@ss$word#1"}).status_code == 200
    assert client.get("/api/devices").status_code == 200


def test_onboard_imports_and_nothing_pending(client, gates):
    rg = gates()
    res = onboard(client, rg, "fw1")
    d = res["device"]
    assert d["version"] == "7.4.4" and d["model"].endswith("60F") and d["status"] == "online"
    assert res["imported"]["interface"] >= 5
    api = rg.gate.find("system/api-user", "fman-api")
    assert api and api["trusthost"] == ["127.0.0.1"]
    assert d["tls_fingerprint"]
    # freshly imported device: nothing to push, no drift
    assert client.get("/api/commit/preview").json()["total"] == 0
    assert client.post(f"/api/devices/{d['id']}/drift?force=true").json()["drift"] == 0


def test_onboard_wrong_password(client, gates):
    rg = gates()
    r = client.post("/api/devices/onboard", json={"name": "x", "host": "127.0.0.1", "ssh_port": rg.ssh_port,
                                                  "https_port": rg.https_port, "username": "admin",
                                                  "password": "nope"})
    assert r.status_code == 400 and "wrong username or password" in r.json()["detail"]


def test_group_push_with_interface_roles_and_order(client, gates):
    a, b = gates("FortiGate-60F", "7.4.4"), gates("FortiGate-40F", "7.2.8")
    g = client.post("/api/groups", json={"name": "branches", "roles": ["WAN", "LAN"]}).json()
    fa = onboard(client, a, "fw-a", g["id"])["device"]
    fb = onboard(client, b, "fw-b", g["id"])["device"]
    client.patch(f"/api/devices/{fa['id']}", json={"intf_map": {"WAN": ["wan1"], "LAN": ["internal1"]}})
    client.patch(f"/api/devices/{fb['id']}", json={"intf_map": {"WAN": ["wan"], "LAN": ["lan1"]}})

    # a global object, used by a group policy, reaches both members
    r = client.post("/api/objects", json={"scope": "global", "table": "address",
                                          "data": {"name": "dns-servers", "type": "ipmask", "subnet": "10.9.9.0/24"}})
    assert r.status_code == 200, r.text
    r = client.post("/api/objects", json={"scope": "group", "scope_id": g["id"], "table": "service",
                                          "data": {"name": "tcp-8443", "protocol": "TCP/UDP/SCTP",
                                                   "tcp-portrange": "8443"}})
    assert r.status_code == 200, r.text
    r = client.post("/api/objects", json={"scope": "group", "scope_id": g["id"], "table": "policy", "data": {
        "name": "grp-allow", "srcintf": [{"name": "LAN"}], "dstintf": [{"name": "WAN"}],
        "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "dns-servers"}], "service": [{"name": "tcp-8443"}],
        "action": "accept", "nat": "enable"}})
    assert r.status_code == 200, r.text

    prev = client.get("/api/commit/preview").json()
    actions = {(c["table"], c["name"], c["action"]): sorted(x["name"] for x in c["devices"]) for c in prev["changes"]}
    assert actions[("policy", "grp-allow", "create")] == ["fw-a", "fw-b"]
    assert actions[("address", "dns-servers", "create")] == ["fw-a", "fw-b"]

    res = client.post("/api/commit", json={}).json()
    assert res["status"] == "ok", res
    for rg, wan in ((a, "wan1"), (b, "wan")):
        pols = rg.gate.db["firewall/policy"]
        assert pols[0]["name"] == "grp-allow"  # group policy above the local one
        assert pols[0]["dstintf"] == [{"name": wan}]
        assert rg.gate.find("firewall/address", "dns-servers")["subnet"] == "10.9.9.0 255.255.255.0"
    assert client.get("/api/commit/preview").json()["total"] == 0
    # our own push does not count as drift
    assert client.post(f"/api/devices/{fa['id']}/drift").json()["drift"] == 0


def test_unmapped_role_is_skipped_and_flagged(client, gates):
    a = gates()
    g = client.post("/api/groups", json={"name": "g1", "roles": ["WAN", "LAN"]}).json()
    onboard(client, a, "fw-a", g["id"])
    client.post("/api/objects", json={"scope": "group", "scope_id": g["id"], "table": "policy", "data": {
        "name": "p1", "srcintf": [{"name": "LAN"}], "dstintf": [{"name": "WAN"}], "srcaddr": [{"name": "all"}],
        "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}]}})
    prev = client.get("/api/commit/preview").json()
    skip = [c for c in prev["changes"] if c["action"] == "skip"]
    assert skip and "not mapped" in skip[0]["reasons"][0]
    assert prev["total"] == 0


def test_proxy_inspection_blocked_on_2gb_74(client, gates):
    a, b = gates("FortiGate-40F", "7.4.4"), gates("FortiGate-60E", "7.4.4")
    fa = onboard(client, a, "fw-40f")["device"]
    fb = onboard(client, b, "fw-60e")["device"]
    assert fa["features"]["proxy-inspection"]["supported"] is False
    assert fb["features"]["proxy-inspection"]["supported"] is True
    for d in (fa, fb):
        r = client.post("/api/objects", json={"scope": "device", "scope_id": d["id"], "table": "policy", "data": {
            "name": "proxy-pol", "srcintf": [{"name": "any"}], "dstintf": [{"name": "any"}],
            "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}], "service": [{"name": "ALL"}],
            "inspection-mode": "proxy"}})
        assert r.status_code == 200, r.text
    prev = client.get("/api/commit/preview").json()
    by = {(c["action"], d["name"]) for c in prev["changes"] for d in c["devices"] if c["name"] == "proxy-pol"}
    assert ("skip", "fw-40f") in by and ("create", "fw-60e") in by


def test_drift_detect_and_resolve(client, gates):
    a = gates()
    d = onboard(client, a, "fw1")["device"]
    # change the running config behind the manager's back
    a.gate.find("firewall/address", "all")["comment"] = "changed on box"
    a.gate.db["firewall/address"].append({"name": "rogue", "type": "ipmask", "subnet": "1.2.3.4 255.255.255.255"})
    a.gate.db["system/dns"][0]["primary"] = "1.1.1.1"
    r = client.post(f"/api/devices/{d['id']}/drift").json()
    assert r["checked"] and r["drift"] == 3
    items = {i["name"]: i for i in client.get(f"/api/devices/{d['id']}/drift").json()}
    assert items["rogue"]["kind"] == "extra" and items["all"]["kind"] == "modified"
    # pull the comment, push DNS back, delete the rogue object at next commit
    assert client.post(f"/api/drift/{items['all']['id']}/resolve", json={"how": "pull"}).status_code == 200
    assert client.post(f"/api/drift/{items['dns']['id']}/resolve", json={"how": "push"}).status_code == 200
    assert client.post(f"/api/drift/{items['rogue']['id']}/resolve", json={"how": "push"}).status_code == 200
    prev = client.get("/api/commit/preview").json()
    acts = {(c["name"], c["action"]) for c in prev["changes"]}
    assert ("dns", "update") in acts and ("rogue", "delete") in acts and ("all", "update") not in acts
    assert client.post("/api/commit", json={}).json()["status"] == "ok"
    assert a.gate.db["system/dns"][0]["primary"] == "96.45.45.45"
    assert a.gate.find("firewall/address", "rogue") is None
    assert client.post(f"/api/devices/{d['id']}/drift?force=true").json()["drift"] == 0


def test_checksum_short_circuit(client, gates):
    a = gates()
    d = onboard(client, a, "fw1")["device"]
    a.gate.requests.clear()
    r = client.post(f"/api/devices/{d['id']}/drift").json()
    assert r["checked"] is False
    assert not any("/cmdb/" in p for _, p in a.gate.requests)


def test_device_settings_and_admin_secret(client, gates):
    a = gates()
    d = onboard(client, a, "fw1")["device"]
    objs = client.get(f"/api/objects?scope=device&scope_id={d['id']}&table_key=interface").json()
    internal1 = next(o for o in objs if o["name"] == "internal1")
    data = dict(internal1["data"], ip="192.168.10.1/24", allowaccess="ping https")
    r = client.put(f"/api/objects/{internal1['id']}", json={"scope": "device", "table": "interface", "data": data})
    assert r.status_code == 200, r.text
    r = client.post("/api/objects", json={"scope": "device", "scope_id": d["id"], "table": "admin",
                                          "data": {"name": "ops", "accprofile": "prof_admin"},
                                          "secret": {"password": "S3cret!pw"}})
    assert r.status_code == 200 and "password" not in r.json()["data"]
    assert client.post("/api/commit", json={}).json()["status"] == "ok"
    assert a.gate.find("system/interface", "internal1")["ip"] == "192.168.10.1 255.255.255.0"
    assert a.gate.find("system/admin", "ops")["password"] == "S3cret!pw"
    assert client.get("/api/commit/preview").json()["total"] == 0  # secret is not kept or re-pushed


def test_join_group_conflict_and_merge(client, gates):
    a = gates()
    d = onboard(client, a, "fw1")["device"]
    g = client.post("/api/groups", json={"name": "g"}).json()
    # identical object on device and group: merged on join
    client.post("/api/objects", json={"scope": "group", "scope_id": g["id"], "table": "service",
                                      "data": {"name": "HTTPS", "protocol": "TCP/UDP/SCTP", "tcp-portrange": "443",
                                               "udp-portrange": "", "category": "General", "comment": "",
                                               "color": 0}})
    r = client.patch(f"/api/devices/{d['id']}", json={"group_id": g["id"]})
    assert r.status_code == 200, r.text
    assert client.get("/api/commit/preview").json()["total"] == 0
    # one group only
    g2 = client.post("/api/groups", json={"name": "g2"}).json()
    assert client.patch(f"/api/devices/{d['id']}", json={"group_id": g2["id"]}).status_code == 409


def test_delete_in_use_refused_and_tombstone(client, gates):
    a = gates()
    d = onboard(client, a, "fw1")["device"]
    addr = client.post("/api/objects", json={"scope": "device", "scope_id": d["id"], "table": "address",
                                             "data": {"name": "h1", "type": "ipmask", "subnet": "10.0.0.1/32"}}).json()
    grp = client.post("/api/objects", json={"scope": "device", "scope_id": d["id"], "table": "addrgrp",
                                            "data": {"name": "g1", "member": [{"name": "h1"}]}}).json()
    assert client.post("/api/commit", json={}).json()["status"] == "ok"
    assert a.gate.find("firewall/addrgrp", "g1")
    assert client.delete(f"/api/objects/{addr['id']}").status_code == 409
    assert client.delete(f"/api/objects/{grp['id']}").status_code == 200
    assert client.delete(f"/api/objects/{addr['id']}").status_code == 200
    assert client.post("/api/commit", json={}).json()["status"] == "ok"
    assert a.gate.find("firewall/address", "h1") is None


def test_helpers():
    assert to_ip_mask("10.0.0.0/24") == "10.0.0.0 255.255.255.0"
    assert caps.parse_version("v7.6.1,build3510") == (7, 6, 1)
    assert caps.is_two_gb("FortiGate-40F") and caps.is_two_gb("FortiWiFi-60F") and not caps.is_two_gb("FortiGate-60E")


def test_scope_options_group_includes_common_builtins(client, gates):
    a, b = gates(), gates("FortiGate-40F", "7.2.8")
    g = client.post("/api/groups", json={"name": "g"}).json()
    onboard(client, a, "fw-a", g["id"])
    onboard(client, b, "fw-b", g["id"])
    names = {o["name"] for o in client.get(f"/api/scope-options?scope=group&scope_id={g['id']}&table_key=address").json()}
    assert "all" in names


def test_env_values_tolerate_quotes(monkeypatch):
    from app.config import _env
    monkeypatch.setenv("FMAN_X", "'p$ss#1'")
    assert _env("FMAN_X") == "p$ss#1"
    monkeypatch.setenv("FMAN_X", '"abc"')
    assert _env("FMAN_X") == "abc"


def test_gui_assets_are_versioned_and_revalidated(client):
    html = client.get("/").text
    assert "/static/app.css?v=" in html and "/static/js/app.js?v=" in html
    r = client.get("/static/app.css")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-cache"
    assert ".sidebar" in r.text


def test_onboard_answers_purge_confirmation_and_reruns(client, gates):
    rg = gates()
    onboard(client, rg, "fw1")
    first = rg.gate.find("system/api-user", "fman-api")
    assert first["trusthost"] == ["127.0.0.1"]
    # running onboarding again on the same FortiGate (fman-api already exists) works
    # and leaves exactly one trusted host and one valid token
    client.delete(f"/api/devices/{client.get('/api/devices').json()[0]['id']}")
    onboard(client, rg, "fw1-again")
    assert rg.gate.find("system/api-user", "fman-api")["trusthost"] == ["127.0.0.1"]
    assert len(rg.gate.tokens) == 1


def test_onboard_slow_login_and_banner(client, gates):
    rg = gates(login_delay=3, banner=True)
    d = onboard(client, rg, "slow")["device"]
    assert d["status"] == "online"


def test_unexpected_question_is_refused():
    import asyncio

    from app.fortios.ssh import CLI, OnboardError

    class Out:
        def __init__(self):
            self.chunks = ["something\r\nDo you want to continue? (y/n)"]

        async def read(self, n):
            return self.chunks.pop(0) if self.chunks else ""

    class In:
        def __init__(self):
            self.sent = []

        def write(self, s):
            self.sent.append(s)

    class Proc:
        stdout, stdin = Out(), In()

    cli = CLI(Proc(), timeout=2)
    try:
        asyncio.run(cli.run("execute something"))
        raise AssertionError("should have refused")
    except OnboardError as exc:
        assert "unexpected question" in str(exc)
    assert Proc.stdin.sent[-1] == "n\n"


def test_confirm_detected_through_ansi_and_split_reads():
    import asyncio

    from app.fortios.ssh import CLI

    class Out:
        chunks = ["purge\r\nThis operation will clear all table!\r\nDo you want to cont", "inue? (y/n)\x1b[K ",
                  "\r\nFGT (trusthost) # "]

        async def read(self, n):
            return self.chunks.pop(0) if self.chunks else ""

    class In:
        sent = []

        def write(self, s):
            self.sent.append(s)

    class Proc:
        stdout, stdin = Out(), In()

    asyncio.run(CLI(Proc(), timeout=2).run("purge"))
    assert "y\n" in Proc.stdin.sent
