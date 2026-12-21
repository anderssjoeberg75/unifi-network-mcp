"""UniFiClient: controller detection, login, CSRF, re-login, API-key auth."""

import asyncio

import httpx

from conftest import FakeController
from unifi_network_mcp.client import UniFiClient
from unifi_network_mcp.config import UniFiSettings


def _client(ctrl: FakeController, **kw) -> UniFiClient:
    s = UniFiSettings(**{"host": "https://unifi.test", **kw})
    return UniFiClient(s, transport=httpx.MockTransport(ctrl.handler))


async def test_classic_login_and_csrf_on_writes():
    ctrl = FakeController(unifi_os=False)
    c = _client(ctrl, username="u", password="p")
    assert (await c.request("GET", "/api/s/default/stat/sta"))["ok"]
    assert (await c.request("POST", "/api/s/default/cmd/stamgr", json_body={"cmd": "kick-sta"}))["ok"]
    assert ctrl.paths() == ["GET /", "POST /api/login", "GET /api/s/default/stat/sta", "POST /api/s/default/cmd/stamgr"]
    assert ctrl.requests[-1].headers["x-csrf-token"] == "csrf-1"
    assert "x-csrf-token" not in ctrl.requests[2].headers  # not on GETs


async def test_unifi_os_prefix_and_login_path():
    ctrl = FakeController(unifi_os=True)
    c = _client(ctrl, username="u", password="p")
    assert (await c.request("GET", "/api/s/default/stat/device"))["ok"]
    assert ctrl.paths() == ["GET /", "POST /api/auth/login", "GET /proxy/network/api/s/default/stat/device"]


async def test_explicit_controller_type_skips_detection():
    ctrl = FakeController(unifi_os=True)
    c = _client(ctrl, username="u", password="p", controller_type="unifi_os")
    await c.request("GET", "/status")
    assert ctrl.paths() == ["POST /api/auth/login", "GET /proxy/network/status"]


async def test_relogin_once_on_expired_session():
    ctrl = FakeController()
    c = _client(ctrl, username="u", password="p")
    await c.request("GET", "/api/s/default/stat/sta")
    ctrl.session_valid = False
    res = await c.request("GET", "/api/s/default/stat/sta")
    assert res["ok"]
    assert ctrl.logins == 2


async def test_parallel_requests_log_in_once():
    ctrl = FakeController()
    c = _client(ctrl, username="u", password="p")
    results = await asyncio.gather(*[c.request("GET", "/api/s/default/stat/sta") for _ in range(10)])
    assert all(r["ok"] for r in results)
    assert ctrl.logins == 1


async def test_api_key_used_for_classic_paths_without_account():
    ctrl = FakeController()
    c = _client(ctrl, api_key="KEY")
    res = await c.request("GET", "/api/s/default/stat/sta")
    assert res["ok"]
    assert ctrl.requests[-1].headers["x-api-key"] == "KEY"
    assert ctrl.logins == 0


async def test_api_key_rejected_gives_helpful_error():
    ctrl = FakeController()
    ctrl.routes["/api/s/default/stat/sta"] = lambda r: httpx.Response(401, json={})
    c = _client(ctrl, api_key="KEY")
    res = await c.request("GET", "/api/s/default/stat/sta")
    assert not res["ok"] and "UNIFI_USERNAME" in res["error"]


async def test_integration_api_requires_key_and_sends_it():
    ctrl = FakeController()
    assert not (await _client(ctrl, username="u", password="p").request("GET", "/integration/v1/sites"))["ok"]
    res = await _client(ctrl, api_key="K").request("GET", "/integration/v1/sites")
    assert res["ok"] and res["data"][0]["internalReference"] == "default"


async def test_missing_credentials():
    res = await _client(FakeController()).request("GET", "/api/s/default/stat/sta")
    assert not res["ok"]


async def test_network_error_is_reported_not_raised():
    def boom(request):
        raise httpx.ConnectError("refused", request=request)

    c = UniFiClient(
        UniFiSettings(host="https://unifi.test", api_key="K", controller_type="classic"),
        transport=httpx.MockTransport(boom),
    )
    res = await c.request("GET", "/api/s/default/stat/sta")
    assert not res["ok"] and "Could not reach" in res["error"]


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("UNIFI_HOST", "https://10.0.0.1:8443/")
    monkeypatch.setenv("UNIFI_SAFE_MODE", "false")
    monkeypatch.setenv("FREJA_UNIFI_SITE", "home")
    monkeypatch.setenv("UNIFI_CA_BUNDLE", "/etc/ca.pem")
    monkeypatch.setenv("UNIFI_API_REQUEST_DENY", "a, b")
    s = UniFiSettings.from_env()
    assert s.host == "https://10.0.0.1:8443"
    assert s.safe_mode is False and s.site == "home"
    assert s.tls_verify == "/etc/ca.pem"
    assert s.api_request_deny == ("a", "b")
