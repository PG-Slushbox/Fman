import asyncio

import pytest

from app.fortios.provision import CLIError, parse_system_status, provision_api_admin, trusthost_cli
from tests.fake_fortigate import STATUS


def test_parse_status():
    st = parse_system_status(STATUS.format(ver="7.6.1", vdom="disable"))
    assert (st.model, st.firmware, st.version_tree) == ("FortiGate-60F", "v7.6.1 build2662", "7.6")
    assert st.serial == "FGT60FTK21000001" and st.hostname == "BRANCH-01"
    assert st.model_supported and st.tree_supported and not st.multi_vdom
    assert parse_system_status(STATUS.format(ver="7.2.9", vdom="multiple")).multi_vdom


def test_trusthost_cli():
    assert trusthost_cli("10.1.1.5") == "10.1.1.5 255.255.255.255"
    assert trusthost_cli("10.1.1.0/24") == "10.1.1.0 255.255.255.0"


def _provision(cli, **kw):
    return asyncio.run(provision_api_admin("127.0.0.1", cli.port, "admin", "pw", "fgtmgr-api", log=lambda m: None, **kw))


@pytest.mark.parametrize("fake_cli", [{"version": v} for v in ("7.2.10", "7.4.4", "7.6.1")], indirect=True)
def test_provision_each_tree(fake_cli):
    res = _provision(fake_cli)
    assert res.api_token == fake_cli.api_key
    assert res.https_port == 8443
    assert res.trusthost == "10.9.9.9"          # taken from the FortiGate's view, not the socket
    assert res.ssh_host_key_fp.startswith("SHA256:")
    cmds = fake_cli.commands
    assert 'set accprofile "super_admin"' in cmds
    assert "set ipv4-trusthost 10.9.9.9 255.255.255.255" in cmds
    assert 'execute api-user generate-key "fgtmgr-api"' in cmds
    assert "config global" not in cmds


@pytest.mark.parametrize("fake_cli", [{"vdom": "multiple"}], indirect=True)
def test_provision_multi_vdom(fake_cli):
    _provision(fake_cli)
    cmds = fake_cli.commands
    assert cmds.index("config global") < cmds.index("config system api-user")


@pytest.mark.parametrize("fake_cli", [{"version": "7.0.15"}], indirect=True)
def test_rejects_unsupported_tree(fake_cli):
    with pytest.raises(CLIError, match="supported tree"):
        _provision(fake_cli)
    assert not any(c.startswith("config system api-user") for c in fake_cli.commands)


def test_trusthost_override(fake_cli):
    assert _provision(fake_cli, trusthost="172.16.0.0/16").trusthost == "172.16.0.0/16"
    assert "set ipv4-trusthost 172.16.0.0 255.255.0.0" in fake_cli.commands


def test_wrong_password(fake_cli):
    with pytest.raises(Exception):
        asyncio.run(provision_api_admin("127.0.0.1", fake_cli.port, "admin", "nope", "x", log=lambda m: None))
