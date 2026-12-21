"""Async client for the UniFi Network Controller.

Handles both controller layouts:
- **UniFi OS** consoles (UDM, UCG, Cloud Key Gen2+, UniFi OS Server): login at `/api/auth/login`,
  the Network app under `/proxy/network/...`, CSRF token refreshed via `X-Updated-CSRF-Token`.
- **Classic** self-hosted Network controller: login at `/api/login`, paths at the root.

and both APIs:
- Integration API v1 (`/integration/v1/...`, `X-API-KEY` header)
- Classic site API (`/api/s/{site}/...`): session login, or the API key when no account is set.

Callers always pass layout-neutral paths (`/api/s/...`, `/integration/v1/...`, `/status`);
the UniFi OS prefix is added here.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Optional

import httpx

from .config import UniFiSettings
from .validation import is_allowed_path  # re-exported for callers

__all__ = ["UniFiClient", "is_allowed_path"]

logger = logging.getLogger("unifi_network_mcp.client")

_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
UNIFI_OS_PREFIX = "/proxy/network"


class UniFiClient:
    """Returns `{"ok": bool, "data"|"error": ...}` dicts and never raises on HTTP/network errors."""

    def __init__(self, settings: UniFiSettings, transport: Optional[httpx.AsyncBaseTransport] = None) -> None:
        self.settings = settings
        self._transport = transport
        self._http: Optional[httpx.AsyncClient] = None
        self._lock = asyncio.Lock()
        self._logged_in = False
        self._csrf_token: Optional[str] = None
        self._unifi_os: Optional[bool] = {"unifi_os": True, "classic": False}.get(settings.controller_type)

    # -- connection -----------------------------------------------------------------
    def _client(self) -> httpx.AsyncClient:
        if self._http is None or self._http.is_closed:
            self._http = httpx.AsyncClient(
                base_url=self.settings.host,
                verify=self.settings.tls_verify,
                timeout=self.settings.timeout,
                transport=self._transport,
                follow_redirects=False,
            )
        return self._http

    async def aclose(self) -> None:
        if self._http is not None:
            await self._http.aclose()
            self._http = None
        self._logged_in = False
        self._csrf_token = None

    async def is_unifi_os(self) -> bool:
        """Detect the controller layout once: UniFi OS answers `GET /` with 200, classic redirects."""
        if self._unifi_os is None:
            async with self._lock:
                if self._unifi_os is None:
                    try:
                        res = await self._client().get("/")
                        self._unifi_os = res.status_code == 200
                    except httpx.RequestError as exc:
                        logger.warning("Controller type detection failed: %s", exc)
                        return False  # don't cache; retry on next call
                    logger.info(
                        "Detected %s controller at %s", "UniFi OS" if self._unifi_os else "classic", self.settings.host
                    )
        return bool(self._unifi_os)

    async def _url(self, path: str) -> str:
        return f"{UNIFI_OS_PREFIX}{path}" if await self.is_unifi_os() else path

    def _remember_csrf(self, res: httpx.Response) -> None:
        token = res.headers.get("x-updated-csrf-token") or res.headers.get("x-csrf-token")
        if token:
            self._csrf_token = token

    async def _login(self, force: bool = False) -> Optional[str]:
        """Log in once (serialized by a lock so parallel calls don't race). Returns an error or None."""
        unifi_os = await self.is_unifi_os()
        async with self._lock:
            if self._logged_in and not force:
                return None
            s = self.settings
            path = "/api/auth/login" if unifi_os else "/api/login"
            body: Dict[str, Any] = {"username": s.username, "password": s.password}
            if not unifi_os:
                body["remember"] = True
            client = self._client()
            client.cookies.clear()
            try:
                res = await client.post(path, json=body)
            except httpx.RequestError as exc:
                return f"Could not reach UniFi controller at {s.host}: {exc}"
            if res.status_code != 200:
                self._logged_in = False
                return f"UniFi login failed (HTTP {res.status_code}): {res.text[:300]}"
            self._remember_csrf(res)
            self._logged_in = True
            logger.info("Logged in to UniFi controller at %s", s.host)
            return None

    # -- requests -------------------------------------------------------------------
    async def request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        s = self.settings
        method = method.upper()
        is_integration = path.startswith("/integration/")
        use_login = not is_integration and s.has_login

        if is_integration and not s.api_key:
            return {"ok": False, "error": "The UniFi Integration API requires UNIFI_API_KEY."}
        if not s.has_credentials:
            return {
                "ok": False,
                "error": "UniFi credentials are not configured. Set UNIFI_API_KEY or UNIFI_USERNAME + UNIFI_PASSWORD.",
            }

        headers: Dict[str, str] = {"Accept": "application/json"}
        # The key authenticates Integration API calls, and classic calls when no account is configured.
        if s.api_key and not use_login:
            headers["X-API-KEY"] = s.api_key

        try:
            url = await self._url(path)
            if use_login:
                err = await self._login()
                if err:
                    return {"ok": False, "error": err}
            res = await self._send(method, url, headers, params, json_body, use_login)
            if res.status_code == 401 and use_login:
                logger.info("UniFi session expired; logging in again")
                err = await self._login(force=True)
                if err:
                    return {"ok": False, "error": err}
                res = await self._send(method, url, headers, params, json_body, use_login)
        except httpx.RequestError as exc:
            logger.warning("%s %s failed: %s", method, path, exc)
            return {"ok": False, "error": f"Could not reach UniFi controller at {s.host}: {exc}"}

        if res.status_code == 401 and not use_login:
            return {
                "ok": False,
                "error": (
                    "UniFi rejected the API key (HTTP 401). The classic /api/s/ API may not accept API keys "
                    "on this controller; set UNIFI_USERNAME + UNIFI_PASSWORD for a local account."
                ),
            }
        if res.status_code >= 400:
            return {"ok": False, "error": f"UniFi API returned HTTP {res.status_code}: {res.text[:400]}"}

        try:
            payload = res.json()
        except ValueError:
            return {"ok": True, "data": res.text}
        if isinstance(payload, dict) and "data" in payload:
            return {"ok": True, "data": payload["data"]}
        return {"ok": True, "data": payload}

    async def _send(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        params: Optional[Dict[str, Any]],
        json_body: Optional[Dict[str, Any]],
        use_login: bool,
    ) -> httpx.Response:
        hdrs = dict(headers)
        if use_login and self._csrf_token and method in _WRITE_METHODS:
            hdrs["X-Csrf-Token"] = self._csrf_token
        res = await self._client().request(method, url, headers=hdrs, params=params, json=json_body)
        self._remember_csrf(res)
        return res
