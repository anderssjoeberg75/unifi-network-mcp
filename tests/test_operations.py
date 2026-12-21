"""Tests for the UniFi MCP tool logic (no network)."""

from typing import Any, Dict, List, Tuple

import httpx
import pytest

from unifi_mcp import operations
from unifi_mcp.client import UniFiClient, is_allowed_path
from unifi_mcp.config import UniFiSettings
from unifi_mcp.health import detect_unifi_issues


class FakeClient(UniFiClient):
    def __init__(self, safe_mode: bool = True, api_key: str = "", fail: bool = False) -> None:
        super().__init__(UniFiSettings(site="default", safe_mode=safe_mode, api_key=api_key, username="u", password="p"))
        self.calls: List[Tuple[str, str, Any]] = []
        self.fail = fail

    async def request(self, method, path, params=None, json_body=None) -> Dict[str, Any]:
        self.calls.append((method, path, json_body))
        if self.fail:
            return {"ok": False, "error": "boom"}
        return {"ok": True, "data": [{"method": method, "path": path}]}


@pytest.mark.parametrize("action", ["system_status", "devices", "clients", "wlans", "networks", "alerts"])
async def test_query_actions(action):
    res = await operations.query(FakeClient(), action)
    assert res["ok"] is True


async def test_query_api_get_path_validation():
    c = FakeClient()
    assert (await operations.query(c, "api_get", endpoint="/etc/passwd"))["ok"] is False
    assert (await operations.query(c, "api_get", endpoint="/api/s/../../status"))["ok"] is False
    assert (await operations.query(c, "api_get", endpoint="/integration/v1/sites"))["ok"] is True


async def test_devices_falls_back_to_integration_api():
    c = FakeClient(api_key="k", fail=True)
    await operations.query(c, "devices")
    assert [p for _, p, _ in c.calls] == ["/api/s/default/stat/device", "/integration/v1/sites"]


async def test_manage_safe_mode_preview_then_execute():
    c = FakeClient(safe_mode=True)
    preview = await operations.manage(c, "restart_device", mac="AA:BB:CC:DD:EE:FF")
    assert preview["data"]["status"] == "confirmation_required"
    assert c.calls == []

    assert (await operations.manage(c, "restart_device", mac="aa:bb:cc:dd:ee:ff", confirm=True))["ok"]
    assert (await operations.manage(c, "adopt_device", mac="aa:bb:cc:dd:ee:ff", confirm=True))["ok"]
    assert (await operations.manage(c, "block_client", mac="11:22:33:44:55:66", confirm=True))["ok"]
    assert (await operations.manage(c, "locate_device", mac="aa:bb:cc:dd:ee:ff", enabled=False, confirm=True))["ok"]
    assert (await operations.manage(c, "set_wlan_enabled", wlan_id="w1", enabled=False, confirm=True))["ok"]
    assert (
        await operations.manage(
            c, "api_request", method="put", endpoint="/api/s/default/rest/wlanconf/abc", payload={"enabled": False}, confirm=True
        )
    )["ok"]

    assert [(m, p) for m, p, _ in c.calls] == [
        ("POST", "/api/s/default/cmd/devmgr"),
        ("POST", "/api/s/default/cmd/devmgr"),
        ("POST", "/api/s/default/cmd/stamgr"),
        ("POST", "/api/s/default/cmd/devmgr"),
        ("PUT", "/api/s/default/rest/wlanconf/w1"),
        ("PUT", "/api/s/default/rest/wlanconf/abc"),
    ]
    assert c.calls[3][2] == {"cmd": "unset-locate", "mac": "aa:bb:cc:dd:ee:ff"}


async def test_manage_without_safe_mode_executes_directly():
    c = FakeClient(safe_mode=False)
    assert (await operations.manage(c, "reconnect_client", mac="aa:bb:cc:dd:ee:ff"))["ok"]
    assert c.calls[0][2] == {"cmd": "kick-sta", "mac": "aa:bb:cc:dd:ee:ff"}


async def test_manage_validation_errors():
    c = FakeClient(safe_mode=False)
    assert (await operations.manage(c, "restart_device"))["ok"] is False
    assert (await operations.manage(c, "set_wlan_enabled", wlan_id="w1"))["ok"] is False
    assert (await operations.manage(c, "api_request", method="GET", endpoint="/api/s/default/x"))["ok"] is False
    assert (await operations.manage(c, "api_request", method="POST", endpoint="/status"))["ok"] is False
    assert c.calls == []


def test_detect_issues():
    devices = [
        {"mac": "AA", "name": "ap1", "state": 2},
        {"mac": "BB", "name": "sw1", "state": 0},
        {"mac": "CC", "name": "ap2", "state": 1, "upgradable": True, "version": "1", "upgrade_to_firmware": "2"},
        {"mac": "DD", "name": "gw", "state": 1, "system-stats": {"cpu": "95", "mem": "10"}},
        {"mac": "EE", "name": "ok", "state": 1},
    ]
    alarms = [{"_id": "a1", "msg": "WAN down"}, {"_id": "a2", "archived": True}]
    ids = [f["id"] for f in detect_unifi_issues(devices, alarms)]
    assert ids == ["unifi_adopt:aa", "unifi_offline:bb", "unifi_upgrade:cc:2", "unifi_load:dd", "unifi_alarm:a1"]


async def test_health_check():
    class DevClient(FakeClient):
        async def request(self, method, path, params=None, json_body=None):
            if path.endswith("stat/device"):
                return {"ok": True, "data": [{"mac": "BB", "name": "sw1", "state": 0}]}
            return {"ok": True, "data": []}

    res = await operations.health_check(DevClient())
    assert res["data"]["device_count"] == 1
    assert res["data"]["findings"][0]["severity"] == "high"


async def test_client_requires_credentials():
    c = UniFiClient(UniFiSettings())
    assert (await c.request("GET", "/api/s/default/stat/sta"))["ok"] is False
    assert (await c.request("GET", "/integration/v1/sites"))["ok"] is False


async def test_client_login_and_csrf(monkeypatch):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.headers.get("x-csrf-token")))
        if request.url.path == "/api/login":
            return httpx.Response(200, json={"meta": {"rc": "ok"}}, headers={"X-Csrf-Token": "tok"})
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"x": 1}]})

    transport = httpx.MockTransport(handler)
    real = httpx.AsyncClient

    def patched(*args, **kwargs):
        kwargs["transport"] = transport
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched)
    c = UniFiClient(UniFiSettings(host="https://unifi.test", username="u", password="p"))
    res = await c.request("POST", "/api/s/default/cmd/stamgr", json_body={"cmd": "kick-sta", "mac": "aa"})
    assert res == {"ok": True, "data": [{"x": 1}]}
    assert seen == [("POST", "/api/login", None), ("POST", "/api/s/default/cmd/stamgr", "tok")]


def test_is_allowed_path():
    assert is_allowed_path("/api/s/default/stat/sta")
    assert not is_allowed_path("/api/login")


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("UNIFI_HOST", "https://10.0.0.1:8443/")
    monkeypatch.setenv("UNIFI_SAFE_MODE", "false")
    monkeypatch.setenv("FREJA_UNIFI_SITE", "home")
    s = UniFiSettings.from_env()
    assert s.host == "https://10.0.0.1:8443"
    assert s.safe_mode is False
    assert s.site == "home"
