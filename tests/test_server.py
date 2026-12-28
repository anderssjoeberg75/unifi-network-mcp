"""MCP-level tests over an in-memory client session."""

import inspect
import json

import httpx
import pytest
from mcp.client import Client
from mcp.types import ElicitResult

from conftest import FakeController
from unifi_network_mcp.client import UniFiClient
from unifi_network_mcp.config import UniFiSettings
from unifi_network_mcp.http_auth import BearerTokenMiddleware, check_http_exposure
from unifi_network_mcp.server import _json, create_server

WRITE_TOOLS = {"unifi_device_command", "unifi_client_command", "unifi_set_wlan_enabled", "unifi_api_request"}


def _server(ctrl: FakeController, **kw):
    s = UniFiSettings(**{"host": "https://unifi.test", "username": "u", "password": "p", **kw})
    return create_server(client=UniFiClient(s, transport=httpx.MockTransport(ctrl.handler)))


async def test_tools_resources_prompts():
    server = _server(FakeController())
    async with Client(server) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {"unifi_query", "unifi_health_check"} | WRITE_TOOLS
        assert tools["unifi_query"].annotations.read_only_hint is True
        assert tools["unifi_device_command"].annotations.destructive_hint is True
        schema = json.dumps(tools["unifi_device_command"].input_schema)
        assert "ctx" not in schema and "approval" not in schema
        assert tools["unifi_query"].output_schema is not None

        uris = {str(r.uri) for r in (await client.list_resources()).resources}
        assert uris == {"unifi://devices", "unifi://clients", "unifi://health"}
        prompt = await client.get_prompt("diagnose_network", {"focus": "Wi-Fi"})
        assert "Wi-Fi" in prompt.messages[0].content.text


async def test_read_only_hides_write_tools():
    async with Client(_server(FakeController(), read_only=True)) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert names.isdisjoint(WRITE_TOOLS)


async def test_query_returns_structured_content():
    async with Client(_server(FakeController())) as client:
        res = await client.call_tool("unifi_query", {"action": "devices", "limit": 2})
    assert res.structured_content["ok"] is True
    assert res.structured_content["data"]["returned"] == 2


def test_json_helper_is_synchronous_and_formats_json():
    """_json performs pure json.dumps serialization and should be synchronous, not async (#47)."""
    assert not inspect.iscoroutinefunction(_json)
    rendered = _json({"ok": True, "count": 2, "obj": object()})
    parsed = json.loads(rendered)
    assert parsed["ok"] is True
    assert parsed["count"] == 2
    assert isinstance(parsed["obj"], str)
    assert "\n  " in rendered


async def test_resource_read():
    async with Client(_server(FakeController())) as client:
        for uri in ("unifi://devices", "unifi://clients", "unifi://health"):
            res = await client.read_resource(uri)
            assert json.loads(res.contents[0].text)["ok"] is True


async def test_preview_without_elicitation_support():
    ctrl = FakeController()
    async with Client(_server(ctrl)) as client:
        res = await client.call_tool("unifi_device_command", {"command": "restart", "mac": "aa:bb:cc:00:00:01"})
        data = res.structured_content["data"]
        assert data["status"] == "confirmation_required"
        res = await client.call_tool(
            "unifi_device_command",
            {"command": "restart", "mac": "aa:bb:cc:00:00:01", "confirm_token": data["confirm_token"]},
        )
    assert res.structured_content["ok"] is True
    assert ctrl.paths()[-1] == "POST /api/s/default/cmd/devmgr"


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_elicitation_asks_the_user(mode):
    ctrl = FakeController()
    asked = []

    async def on_elicit(context, params):
        asked.append(params.message)
        return ElicitResult(action="accept", content={"approve": True})

    async with Client(_server(ctrl), elicitation_callback=on_elicit, mode=mode) as client:
        res = await client.call_tool("unifi_client_command", {"command": "block", "mac": "aa:bb:cc:00:00:09"})
    assert res.structured_content["ok"] is True
    assert asked and "block client aa:bb:cc:00:00:09" in asked[0]
    assert ctrl.paths()[-1] == "POST /api/s/default/cmd/stamgr"


async def test_elicitation_decline():
    ctrl = FakeController()

    async def on_elicit(context, params):
        return ElicitResult(action="decline")

    async with Client(_server(ctrl), elicitation_callback=on_elicit) as client:
        res = await client.call_tool("unifi_client_command", {"command": "block", "mac": "aa:bb:cc:00:00:09"})
    assert res.structured_content["ok"] is False
    assert not any("stamgr" in p for p in ctrl.paths())


async def test_bearer_token_middleware():
    from starlette.applications import Starlette
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route

    app = Starlette(routes=[Route("/mcp", lambda r: PlainTextResponse("ok"))])
    guarded = BearerTokenMiddleware(app, "s3cret")
    transport = httpx.ASGITransport(app=guarded)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        assert (await c.get("/mcp")).status_code == 401
        assert (await c.get("/mcp", headers={"Authorization": "Bearer wrong"})).status_code == 401
        assert (await c.get("/mcp", headers={"Authorization": "Bearer s3cret"})).status_code == 200


def test_http_exposure_check():
    check_http_exposure("127.0.0.1", "")
    check_http_exposure("0.0.0.0", "tok")
    with pytest.raises(SystemExit):
        check_http_exposure("0.0.0.0", "")
