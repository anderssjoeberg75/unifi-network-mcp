# unifi-network-mcp

An [MCP](https://modelcontextprotocol.io) server for the **UniFi Network Controller**. It lets an MCP client
(Claude Desktop, Claude Code, Freja, …) inspect your UniFi network and make guarded changes.

Extracted from the UniFi tool in the Freja AI assistant.

## Features

- Works with **UniFi OS** consoles (UDM, UCG, Cloud Key Gen2+) and the **classic** self-hosted controller,
  detected automatically.
- Compact, filtered list output (`search`, `limit`, `detail`) so responses fit in the model's context.
- **Secrets are redacted** (Wi-Fi passphrases, RADIUS/VPN secrets, SSH passwords, device auth keys).
- **Safe mode**: changes need the user's approval, either asked directly by the client (MCP elicitation)
  or through a single-use `confirm_token` bound to the exact change.
- Read-only mode, a blocklist for dangerous raw endpoints, and token auth for the HTTP transport.

## Tools

| Tool | Kind | What it does |
|---|---|---|
| `unifi_query` | read | `system_status`, `devices`, `clients`, `wlans`, `networks`, `alerts`, or `api_get` (any GET under `/integration/v1/` or `/api/s/`) |
| `unifi_health_check` | read | Devices awaiting adoption, offline devices, firmware upgrades, high CPU/RAM, open alarms, with suggested fixes |
| `unifi_device_command` | write | `adopt`, `restart`, `upgrade`, `locate_on`, `locate_off` a device by MAC |
| `unifi_client_command` | write | `block`, `unblock`, `reconnect` a client by MAC |
| `unifi_set_wlan_enabled` | write | Turn an SSID on or off |
| `unifi_api_request` | write | Advanced: POST/PUT/PATCH/DELETE under `/integration/v1/` or `/api/s/` |

Resources: `unifi://devices`, `unifi://clients`, `unifi://health`. Prompt: `diagnose_network`.

Write tools are not registered at all when `UNIFI_READ_ONLY=true`.

### How approval works (safe mode)

1. If the client supports MCP elicitation, the server asks the **user** directly ("Allow this UniFi change?
   restart device aa:bb:…") and only runs the change if they approve.
2. Otherwise the tool returns `status: confirmation_required`, a preview and a `confirm_token`. The token is
   valid for 5 minutes (`UNIFI_CONFIRM_TTL`), works once, and only for the identical change. The model must
   show the preview to the user and call again with the token after they approve.

Set `UNIFI_SAFE_MODE=false` to run changes directly.

### `unifi_api_request` policy

Paths must start with `/integration/v1/` or `/api/s/` and may not contain `..`, `//`, `%`, `?` or `#`.
Always blocked: `cmd/sitemgr` (admins, sites), `cmd/system` (controller reboot/shutdown), `cmd/backup`,
`rest/admin`, `setting/mgmt` (SSH credentials) and `setting/super_*` (controller-wide settings).
Tighten further with `UNIFI_API_REQUEST_ALLOW` (allowed path prefixes) and `UNIFI_API_REQUEST_DENY`
(extra regex patterns).

## Authentication

- **Local account** (`UNIFI_USERNAME` + `UNIFI_PASSWORD`, recommended): session login with CSRF handling and
  automatic re-login. Create a dedicated local user; give it a read-only role if you only need the read tools.
- **API key** (`UNIFI_API_KEY`): used for the Integration API (`/integration/v1/...`). Without an account it
  is also sent on `/api/s/...` calls; if the controller rejects it there you get a clear error and should add
  an account.

## Configuration

| Variable | Default | |
|---|---|---|
| `UNIFI_HOST` | `https://localhost:8443` | Controller URL (UniFi OS: `https://<console-ip>`) |
| `UNIFI_SITE` | `default` | Site name |
| `UNIFI_CONTROLLER_TYPE` | `auto` | `auto`, `unifi_os` or `classic` |
| `UNIFI_USERNAME` / `UNIFI_PASSWORD` | | Local account |
| `UNIFI_API_KEY` | | API key |
| `UNIFI_VERIFY_SSL` | `false` | Verify the controller's TLS certificate |
| `UNIFI_CA_BUNDLE` | | Path to a CA file to verify a self-signed controller certificate (implies verification) |
| `UNIFI_SAFE_MODE` | `true` | Require approval for changes |
| `UNIFI_CONFIRM_TTL` | `300` | Seconds a `confirm_token` is valid |
| `UNIFI_READ_ONLY` | `false` | Hide all write tools |
| `UNIFI_REDACT_SECRETS` | `true` | Redact secrets in responses |
| `UNIFI_API_REQUEST_ALLOW` / `_DENY` | | Comma-separated policy for `unifi_api_request` |
| `UNIFI_TIMEOUT` | `15` | Request timeout in seconds |
| `UNIFI_MCP_HTTP_TOKEN` | | Bearer token for the HTTP transports |
| `UNIFI_MCP_HTTP_HOST` / `_PORT` | `127.0.0.1` / `8000` | HTTP listen address |

`FREJA_UNIFI_*` names are accepted as fallbacks. See `.env.example`.

## Install and run

```bash
uvx --from git+https://github.com/anderssjoeberg75/unifi-network-mcp unifi-network-mcp
```

or `pip install git+https://github.com/anderssjoeberg75/unifi-network-mcp`, then `unifi-network-mcp`.
Requires Python 3.10+.

### Claude Desktop / Claude Code

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/anderssjoeberg75/unifi-network-mcp", "unifi-network-mcp"],
      "env": {
        "UNIFI_HOST": "https://192.168.1.1",
        "UNIFI_USERNAME": "mcp",
        "UNIFI_PASSWORD": "…"
      }
    }
  }
}
```

### HTTP / Docker

```bash
UNIFI_MCP_HTTP_TOKEN=change-me unifi-network-mcp --transport streamable-http   # http://127.0.0.1:8000/mcp
docker build -t unifi-network-mcp .
docker run -p 8000:8000 -e UNIFI_MCP_HTTP_TOKEN=change-me -e UNIFI_HOST=https://192.168.1.1 \
  -e UNIFI_USERNAME=mcp -e UNIFI_PASSWORD=… unifi-network-mcp
```

The server refuses to listen on anything but loopback without `UNIFI_MCP_HTTP_TOKEN`. Clients send
`Authorization: Bearer <token>`.

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check src tests && ruff format --check src tests && mypy src
```

Tests run against a fake controller (`tests/conftest.py`) with synthetic sample responses in `tests/fixtures/`.

## Releasing

Push a tag like `v0.2.0`. `.github/workflows/release.yml` builds and publishes to PyPI once a trusted
publisher for this repository is configured on pypi.org (environment `pypi`).
