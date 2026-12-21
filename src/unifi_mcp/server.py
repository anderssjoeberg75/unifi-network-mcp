"""MCP server exposing the UniFi Network Controller as tools."""

from __future__ import annotations

import argparse
import logging
from typing import Any, Dict, Literal, Optional

from mcp.server import MCPServer
from mcp.types import ToolAnnotations

from . import __version__, operations
from .client import UniFiClient
from .config import UniFiSettings

logger = logging.getLogger("unifi_mcp")

mcp = MCPServer(
    name="unifi",
    version=__version__,
    instructions=(
        "Tools for a UniFi Network Controller. Use unifi_query to inspect, unifi_health_check for a "
        "summary of problems, and unifi_manage for changes. Always ask the user before calling "
        "unifi_manage with confirm=true."
    ),
)

_client: Optional[UniFiClient] = None


def get_client() -> UniFiClient:
    global _client
    if _client is None:
        _client = UniFiClient(UniFiSettings.from_env())
    return _client


def set_client(client: Optional[UniFiClient]) -> None:
    """Override the client (used by tests or embedding applications)."""
    global _client
    _client = client


QueryAction = Literal["system_status", "devices", "clients", "wlans", "networks", "alerts", "api_get"]
ManageAction = Literal[
    "adopt_device",
    "restart_device",
    "upgrade_device",
    "locate_device",
    "block_client",
    "unblock_client",
    "reconnect_client",
    "set_wlan_enabled",
    "api_request",
]


@mcp.tool(
    name="unifi_query",
    description=(
        "Query the UniFi Network Controller. action: 'system_status' (controller & site health), "
        "'devices' (APs, switches, gateways), 'clients' (active wired/wireless clients), 'wlans' (Wi-Fi SSIDs), "
        "'networks' (VLANs/subnets), 'alerts' (alarms), or 'api_get' (any GET path starting with "
        "'/integration/v1/' or '/api/s/', given in endpoint, with optional params)."
    ),
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)
async def unifi_query(
    action: QueryAction,
    endpoint: Optional[str] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return await operations.query(get_client(), action, endpoint=endpoint, params=params)


@mcp.tool(
    name="unifi_manage",
    description=(
        "Change the UniFi Network Controller: adopt/restart/upgrade/locate devices (mac), "
        "block/unblock/reconnect clients (mac), enable/disable a WLAN (wlan_id, enabled), or 'api_request' "
        "(method POST/PUT/PATCH/DELETE, endpoint under '/integration/v1/' or '/api/s/', payload, params). "
        "With safe mode on, a call without confirm=true only returns a preview. Ask the user before "
        "calling with confirm=true."
    ),
    annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
)
async def unifi_manage(
    action: ManageAction,
    mac: Optional[str] = None,
    wlan_id: Optional[str] = None,
    enabled: Optional[bool] = None,
    method: Optional[str] = None,
    endpoint: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    confirm: bool = False,
) -> Dict[str, Any]:
    return await operations.manage(
        get_client(),
        action,
        mac=mac,
        wlan_id=wlan_id,
        enabled=enabled,
        method=method,
        endpoint=endpoint,
        payload=payload,
        params=params,
        confirm=confirm,
    )


@mcp.tool(
    name="unifi_health_check",
    description=(
        "Scan UniFi devices and open alarms for problems: devices awaiting adoption, offline devices, "
        "available firmware upgrades, high CPU/RAM, and unarchived alarms. Returns findings with "
        "severity and suggested actions."
    ),
    annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),
)
async def unifi_health_check() -> Dict[str, Any]:
    return await operations.health_check(get_client())


def main() -> None:
    parser = argparse.ArgumentParser(description="UniFi Network Controller MCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport (default: stdio)",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
