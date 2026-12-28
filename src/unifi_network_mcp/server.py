"""MCP server exposing the UniFi Network Controller as tools, resources and a prompt."""

import argparse
import json
import logging
import os
from contextlib import asynccontextmanager
from typing import Annotated, Any, AsyncIterator, Dict, Literal, Optional

from mcp.server import MCPServer
from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.resolve import Elicit, Resolve
from mcp.types import ToolAnnotations

from . import __version__
from .client import UniFiClient
from .config import UniFiSettings
from .confirm import ConfirmationStore
from .http_auth import BearerTokenMiddleware, check_http_exposure
from .models import ApproveChange, ToolResult
from .operations import Approver, UniFiOperations
from .validation import normalize_mac

logger = logging.getLogger("unifi_network_mcp")

READ = ToolAnnotations(read_only_hint=True, open_world_hint=True)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True)

INSTRUCTIONS = (
    "Tools for a UniFi Network Controller. Start with unifi_health_check or unifi_query; list results are "
    "summarized and capped (use search, limit, detail=true for more). Write tools change the live network: "
    "with safe mode on they return a preview and a confirm_token, or ask the user directly when the client "
    "supports it. Only pass confirm_token after the user has approved that exact preview. Secrets such as "
    "Wi-Fi passphrases are redacted."
)


def _client_can_elicit(ctx: Context) -> bool:
    try:
        caps = ctx.client_capabilities
    except Exception:  # no active request context
        return False
    elicitation = getattr(caps, "elicitation", None) if caps is not None else None
    return elicitation is not None and (
        getattr(elicitation, "form", None) is not None or getattr(elicitation, "url", None) is None
    )


def _approver_from(outcome: Any) -> Optional[Approver]:
    """Turn the resolved elicitation outcome into the approver the operations layer expects."""
    if isinstance(outcome, AcceptedElicitation):
        if outcome.data is None:  # the resolver did not ask
            return None
        decision: Optional[bool] = bool(getattr(outcome.data, "approve", False))
    else:  # declined or cancelled
        decision = False

    async def approve(_message: str) -> Optional[bool]:
        return decision

    return approve


def create_server(settings: Optional[UniFiSettings] = None, client: Optional[UniFiClient] = None) -> MCPServer:
    settings = settings or (client.settings if client else UniFiSettings.from_env())
    client = client or UniFiClient(settings)
    ops = UniFiOperations(client, ConfirmationStore(ttl=settings.confirm_ttl))

    @asynccontextmanager
    async def lifespan(_server: MCPServer) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await client.aclose()

    mcp = MCPServer(name="unifi", version=__version__, instructions=INSTRUCTIONS, lifespan=lifespan)

    def wrap(res: Dict[str, Any]) -> ToolResult:
        return ToolResult(ok=bool(res.get("ok")), data=res.get("data"), error=res.get("error"))

    # -- read tools -----------------------------------------------------------------
    @mcp.tool(
        name="unifi_query",
        description=(
            "Read from the UniFi Network Controller. action: 'system_status' (controller & site health), "
            "'devices' (APs, switches, gateways), 'clients' (connected clients), 'wlans' (Wi-Fi SSIDs), "
            "'networks' (VLANs/subnets), 'alerts' (alarms), or 'api_get' (any GET path under '/integration/v1/' "
            "or '/api/s/' in endpoint; query parameters in params). Lists are summarized: search filters by "
            "name/MAC/IP, limit caps the count (default 50, max 500), detail=true returns full objects."
        ),
        annotations=READ,
    )
    async def unifi_query(
        action: Literal["system_status", "devices", "clients", "wlans", "networks", "alerts", "api_get"],
        endpoint: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        search: Optional[str] = None,
        limit: Optional[int] = None,
        detail: bool = False,
    ) -> ToolResult:
        return wrap(
            await ops.query(action, endpoint=endpoint, params=params, detail=detail, search=search, limit=limit)
        )

    @mcp.tool(
        name="unifi_health_check",
        description=(
            "Scan devices and open alarms for problems: devices awaiting adoption, offline devices, firmware "
            "upgrades, high CPU/RAM, unarchived alarms. Returns findings with severity and suggested actions."
        ),
        annotations=READ,
    )
    async def unifi_health_check() -> ToolResult:
        return wrap(await ops.health_check())

    # -- write tools ----------------------------------------------------------------
    def needs_question(ctx: Context, confirm_token: Optional[str]) -> bool:
        """Ask the user directly only in safe mode, without a token, when the client can show a form."""
        return settings.safe_mode and not settings.read_only and not confirm_token and _client_can_elicit(ctx)

    def ask(describe: str) -> Elicit[ApproveChange]:
        return Elicit(f"Allow this UniFi change? {describe}", ApproveChange)

    Approval = ElicitationResult[ApproveChange]

    if not settings.read_only:

        async def approve_device(
            command: str, mac: str, confirm_token: Optional[str], ctx: Context
        ) -> Optional[Elicit[ApproveChange]]:
            norm = normalize_mac(mac)
            return ask(f"{command} device {norm}") if norm and needs_question(ctx, confirm_token) else None

        async def approve_client(
            command: str, mac: str, confirm_token: Optional[str], ctx: Context
        ) -> Optional[Elicit[ApproveChange]]:
            norm = normalize_mac(mac)
            return ask(f"{command} client {norm}") if norm and needs_question(ctx, confirm_token) else None

        async def approve_wlan(
            wlan_id: str, enabled: bool, confirm_token: Optional[str], ctx: Context
        ) -> Optional[Elicit[ApproveChange]]:
            what = f"{'enable' if enabled else 'disable'} WLAN {wlan_id}"
            return ask(what) if needs_question(ctx, confirm_token) else None

        async def approve_api(
            method: str, endpoint: str, confirm_token: Optional[str], ctx: Context
        ) -> Optional[Elicit[ApproveChange]]:
            return ask(f"{method} {endpoint}") if needs_question(ctx, confirm_token) else None

        @mcp.tool(
            name="unifi_device_command",
            description=(
                "Run a command on a UniFi device (AP, switch, gateway) by MAC: 'adopt', 'restart', 'upgrade' "
                "(firmware), 'locate_on' / 'locate_off' (blink LED). Safe mode: asks the user directly when the "
                "client supports it, otherwise returns a preview and confirm_token; call again with the token only "
                "after the user approves."
            ),
            annotations=WRITE,
        )
        async def unifi_device_command(
            command: Literal["adopt", "restart", "upgrade", "locate_on", "locate_off"],
            mac: str,
            approval: Annotated[Approval, Resolve(approve_device)],
            confirm_token: Optional[str] = None,
        ) -> ToolResult:
            return wrap(await ops.device_command(command, mac, confirm_token, _approver_from(approval)))

        @mcp.tool(
            name="unifi_client_command",
            description=(
                "Act on a connected client by MAC: 'block', 'unblock', or 'reconnect' (kick so it reconnects). "
                "Safe mode: asks the user directly, or returns a preview + confirm_token."
            ),
            annotations=WRITE,
        )
        async def unifi_client_command(
            command: Literal["block", "unblock", "reconnect"],
            mac: str,
            approval: Annotated[Approval, Resolve(approve_client)],
            confirm_token: Optional[str] = None,
        ) -> ToolResult:
            return wrap(await ops.client_command(command, mac, confirm_token, _approver_from(approval)))

        @mcp.tool(
            name="unifi_set_wlan_enabled",
            description=(
                "Enable or disable a Wi-Fi network (SSID). wlan_id is the WLAN's _id from unifi_query(action='wlans'). "
                "Safe mode: asks the user directly, or returns a preview + confirm_token."
            ),
            annotations=WRITE,
        )
        async def unifi_set_wlan_enabled(
            wlan_id: str,
            enabled: bool,
            approval: Annotated[Approval, Resolve(approve_wlan)],
            confirm_token: Optional[str] = None,
        ) -> ToolResult:
            return wrap(await ops.set_wlan_enabled(wlan_id, enabled, confirm_token, _approver_from(approval)))

        @mcp.tool(
            name="unifi_api_request",
            description=(
                "Advanced: send POST/PUT/PATCH/DELETE to a UniFi path under '/integration/v1/' or '/api/s/'. "
                "Admin, site, backup, controller-system and SSH-credential endpoints are blocked. Prefer the "
                "specific tools. Safe mode: asks the user directly, or returns a preview + confirm_token."
            ),
            annotations=WRITE,
        )
        async def unifi_api_request(
            method: Literal["POST", "PUT", "PATCH", "DELETE"],
            endpoint: str,
            approval: Annotated[Approval, Resolve(approve_api)],
            payload: Optional[Dict[str, Any]] = None,
            params: Optional[Dict[str, Any]] = None,
            confirm_token: Optional[str] = None,
        ) -> ToolResult:
            return wrap(
                await ops.api_request(method, endpoint, payload, params, confirm_token, _approver_from(approval))
            )

    # -- resources ------------------------------------------------------------------
    async def _json(res: Dict[str, Any]) -> str:
        return json.dumps(res, indent=2, default=str)

    @mcp.resource(
        "unifi://devices", name="devices", description="Summary of UniFi devices.", mime_type="application/json"
    )
    async def devices_resource() -> str:
        return await _json(await ops.query("devices", limit=500))

    @mcp.resource(
        "unifi://clients", name="clients", description="Summary of connected clients.", mime_type="application/json"
    )
    async def clients_resource() -> str:
        return await _json(await ops.query("clients", limit=500))

    @mcp.resource(
        "unifi://health", name="health", description="Current UniFi health findings.", mime_type="application/json"
    )
    async def health_resource() -> str:
        return await _json(await ops.health_check())

    # -- prompts --------------------------------------------------------------------
    @mcp.prompt(name="diagnose_network", description="Diagnose the UniFi network and propose fixes.")
    def diagnose_network(focus: str = "") -> str:
        extra = f" Focus on: {focus}." if focus else ""
        return (
            "Diagnose my UniFi network." + extra + " First call unifi_health_check, then unifi_query for "
            "system_status, devices and alerts as needed. Summarize problems by severity, explain likely causes, "
            "and propose fixes. Do not run any write tool; list the changes you would make and wait for my approval."
        )

    return mcp


_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


def configure_logging(level_name: Optional[str] = None) -> str:
    """Configure stderr logging safely and clamp HTTP transport loggers to avoid leaking auth headers (#42)."""
    raw = (os.environ.get("UNIFI_LOG_LEVEL", "INFO") if level_name is None else level_name).strip().upper()
    level = raw if raw in _VALID_LOG_LEVELS else "INFO"
    logging.basicConfig(level=level)  # logs go to stderr
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    return level


def main() -> None:
    parser = argparse.ArgumentParser(description="UniFi Network Controller MCP server")
    parser.add_argument("--transport", choices=["stdio", "streamable-http", "sse"], default="stdio")
    parser.add_argument("--host", default=os.environ.get("UNIFI_MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("UNIFI_MCP_HTTP_PORT", "8000")))
    args = parser.parse_args()
    configure_logging()

    server = create_server()
    if args.transport == "stdio":
        server.run("stdio")
        return

    import uvicorn

    token = os.environ.get("UNIFI_MCP_HTTP_TOKEN", "").strip()
    check_http_exposure(args.host, token)
    app: Any = (
        server.streamable_http_app(host=args.host)
        if args.transport == "streamable-http"
        else server.sse_app(host=args.host)
    )
    if token:
        app = BearerTokenMiddleware(app, token)
    else:
        logger.warning("HTTP transport without UNIFI_MCP_HTTP_TOKEN; only listening on %s", args.host)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
