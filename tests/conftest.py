"""Shared fixtures: a fake UniFi controller behind httpx.MockTransport."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx
import pytest

from unifi_network_mcp.client import UniFiClient
from unifi_network_mcp.config import UniFiSettings
from unifi_network_mcp.confirm import ConfirmationStore
from unifi_network_mcp.operations import UniFiOperations

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> Dict[str, Any]:
    return json.loads((FIXTURES / name).read_text())


class FakeController:
    """Routes requests by path; records every request for assertions."""

    def __init__(self, unifi_os: bool = False) -> None:
        self.unifi_os = unifi_os
        self.requests: List[httpx.Request] = []
        self.routes: Dict[str, Callable[[httpx.Request], httpx.Response]] = {}
        self.session_valid = True
        self.logins = 0
        prefix = "/proxy/network" if unifi_os else ""
        self.prefix = prefix
        for path, fixture in {
            "/api/s/default/stat/device": "stat_device.json",
            "/api/s/default/rest/wlanconf": "rest_wlanconf.json",
            "/api/s/default/stat/alarm": "stat_alarm.json",
            "/integration/v1/sites": "integration_sites.json",
        }.items():
            self.routes[prefix + path] = lambda r, f=fixture: httpx.Response(200, json=load(f))

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/" and request.method == "GET":
            return httpx.Response(
                200 if self.unifi_os else 302, headers={} if self.unifi_os else {"location": "/manage"}
            )
        login_path = "/api/auth/login" if self.unifi_os else "/api/login"
        if path == login_path:
            self.logins += 1
            self.session_valid = True
            return httpx.Response(
                200, json={}, headers={"X-Csrf-Token": f"csrf-{self.logins}", "set-cookie": "TOKEN=abc; Path=/"}
            )
        has_auth = "x-api-key" in request.headers or ("cookie" in request.headers and self.session_valid)
        if not has_auth:
            return httpx.Response(401, json={"meta": {"rc": "error", "msg": "api.err.LoginRequired"}})
        route = self.routes.get(path)
        if route:
            return route(request)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"path": path}]})

    def paths(self) -> List[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]


@pytest.fixture
def controller() -> FakeController:
    return FakeController()


def make_ops(controller: FakeController, **overrides: Any) -> UniFiOperations:
    defaults: Dict[str, Any] = dict(host="https://unifi.test", username="u", password="p", controller_type="auto")
    defaults.update(overrides)
    client = UniFiClient(UniFiSettings(**defaults), transport=httpx.MockTransport(controller.handler))
    return UniFiOperations(client, ConfirmationStore(ttl=defaults.get("confirm_ttl", 300.0)))


@pytest.fixture
def ops_factory(controller: FakeController) -> Callable[..., UniFiOperations]:
    def factory(ctrl: Optional[FakeController] = None, **overrides: Any) -> UniFiOperations:
        return make_ops(ctrl or controller, **overrides)

    return factory
