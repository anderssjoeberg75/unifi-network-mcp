# unifi-network-mcp

An [MCP](https://modelcontextprotocol.io) server for the **UniFi Network Controller**.
It lets an MCP client (Claude Desktop, Claude Code, Freja, …) inspect your UniFi network and
run guarded management actions.

Extracted from the UniFi tool in the Freja AI assistant.

## Tools

| Tool | Kind | What it does |
|---|---|---|
| `unifi_query` | read-only | `system_status`, `devices`, `clients`, `wlans`, `networks`, `alerts`, or `api_get` (any GET under `/integration/v1/` or `/api/s/`) |
| `unifi_health_check` | read-only | Finds devices awaiting adoption, offline devices, firmware upgrades, high CPU/RAM and open alarms, with suggested actions |
| `unifi_manage` | write | `adopt_device`, `restart_device`, `upgrade_device`, `locate_device`, `block_client`, `unblock_client`, `reconnect_client`, `set_wlan_enabled`, `api_request` (POST/PUT/PATCH/DELETE) |

### Safe mode

Safe mode is **on** by default: `unifi_manage` without `confirm=true` only returns a preview
(`status: confirmation_required`) of what would be sent. The client should show it to the user
and call again with `confirm=true` once they agree. Set `UNIFI_SAFE_MODE=false` to execute directly.

Raw API calls are limited to paths under `/integration/v1/` and `/api/s/`.

## Authentication

Two APIs are supported:

- **Integration API v1** – set `UNIFI_API_KEY`; used for `/integration/v1/...` paths (`X-API-KEY` header).
- **Classic controller API** – set `UNIFI_USERNAME` and `UNIFI_PASSWORD` (a local controller account);
  used for `/api/s/{site}/...` paths via `POST /api/login` session cookie + CSRF token, with automatic
  re-login when the session expires.

## Configuration

| Variable | Default | |
|---|---|---|
| `UNIFI_HOST` | `https://localhost:8443` | Controller URL |
| `UNIFI_SITE` | `default` | Site name |
| `UNIFI_API_KEY` | | Integration API key |
| `UNIFI_USERNAME` / `UNIFI_PASSWORD` | | Local controller account |
| `UNIFI_VERIFY_SSL` | `false` | Verify the controller's TLS certificate |
| `UNIFI_SAFE_MODE` | `true` | Require `confirm=true` for write actions |
| `UNIFI_TIMEOUT` | `15` | Request timeout in seconds |

The `FREJA_UNIFI_*` names used by Freja are accepted as fallbacks. See `.env.example`.

## Install and run

```bash
pip install git+https://github.com/anderssjoeberg75/unifi-network-mcp.git
unifi-mcp                               # stdio (default)
unifi-mcp --transport streamable-http   # HTTP
```

Requires Python 3.10+ and `mcp>=2`.

### Claude Desktop / Claude Code

```json
{
  "mcpServers": {
    "unifi": {
      "command": "unifi-mcp",
      "env": {
        "UNIFI_HOST": "https://192.168.1.1:8443",
        "UNIFI_USERNAME": "mcp-readonly",
        "UNIFI_PASSWORD": "…"
      }
    }
  }
}
```

Or with Claude Code: `claude mcp add unifi -e UNIFI_HOST=https://192.168.1.1:8443 -e UNIFI_API_KEY=… -- unifi-mcp`

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Limitations

- UniFi OS consoles (UDM, UCG, Cloud Key Gen2+) serve the classic API under `/proxy/network/api/...`
  and log in via `/api/auth/login`; this server currently targets the standalone controller layout.
