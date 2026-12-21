"""Smoke test: the MCP server lists its tools over an in-memory session."""

import pytest

from unifi_mcp import server


async def test_tools_registered():
    tools = await server.mcp.list_tools()
    names = sorted(t.name for t in tools)
    assert names == ["unifi_health_check", "unifi_manage", "unifi_query"]
    by_name = {t.name: t for t in tools}
    assert by_name["unifi_query"].annotations.read_only_hint is True
    assert by_name["unifi_manage"].annotations.destructive_hint is True
