"""Bearer-token guard for the HTTP transports."""

from __future__ import annotations

import hmac
import json
from typing import Any, Awaitable, Callable, MutableMapping

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class BearerTokenMiddleware:
    """Reject HTTP requests that lack `Authorization: Bearer <token>`. Lifespan events pass through."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self.app = app
        self._expected = f"Bearer {token}".encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            supplied = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(supplied, self._expected):
                body = json.dumps({"error": "unauthorized"}).encode()
                await send(
                    {
                        "type": "http.response.start",
                        "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")],
                    }
                )
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


def check_http_exposure(host: str, token: str) -> None:
    """Refuse to listen beyond loopback without a token."""
    if host not in LOOPBACK_HOSTS and not token:
        raise SystemExit(
            f"Refusing to listen on {host} without authentication. Set UNIFI_MCP_HTTP_TOKEN, or bind to 127.0.0.1."
        )
