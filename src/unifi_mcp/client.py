"""Async client for the UniFi Network Controller.

Supports both:
- UniFi Integration API v1 (`X-API-KEY` header on `/integration/v1/...`)
- Classic controller REST API (`POST /api/login` session cookie + CSRF token on `/api/s/{site}/...`)
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

import httpx

from .config import UniFiSettings

logger = logging.getLogger("unifi_mcp.client")

_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def is_allowed_path(endpoint: str) -> bool:
    """Only the Integration API and the site-scoped classic API may be called."""
    if ".." in endpoint:
        return False
    return endpoint.startswith("/integration/v1/") or endpoint.startswith("/api/s/")


class UniFiClient:
    """Async client that returns `{"ok": bool, "data"|"error": ...}` dicts and never raises."""

    def __init__(self, settings: UniFiSettings) -> None:
        self.settings = settings
        self._cookies: Optional[httpx.Cookies] = None
        self._csrf_token: Optional[str] = None

    async def _login(self, client: httpx.AsyncClient) -> Optional[str]:
        s = self.settings
        res = await client.post(
            f"{s.host}/api/login",
            json={"username": s.username, "password": s.password, "remember": True},
        )
        if res.status_code != 200:
            return f"UniFi login failed (HTTP {res.status_code}): {res.text[:300]}"
        self._cookies = client.cookies
        self._csrf_token = res.headers.get("X-Csrf-Token") or res.headers.get("x-csrf-token")
        logger.info("Logged in to UniFi controller at %s", s.host)
        return None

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
        use_login = not is_integration and bool(s.username and s.password)

        if is_integration and not s.api_key:
            return {"ok": False, "error": "The UniFi Integration API requires UNIFI_API_KEY."}
        if not is_integration and not use_login and not s.api_key:
            return {
                "ok": False,
                "error": "UniFi credentials are not configured. Set UNIFI_API_KEY or UNIFI_USERNAME + UNIFI_PASSWORD.",
            }

        url = f"{s.host}{path}"
        headers: Dict[str, str] = {"Accept": "application/json"}
        if s.api_key and is_integration:
            headers["X-API-KEY"] = s.api_key

        try:
            async with httpx.AsyncClient(verify=s.verify_ssl, timeout=s.timeout, cookies=self._cookies) as client:
                if use_login and self._cookies is None:
                    err = await self._login(client)
                    if err:
                        return {"ok": False, "error": err}

                if self._csrf_token and method in _WRITE_METHODS:
                    headers["X-Csrf-Token"] = self._csrf_token

                res = await client.request(method, url, headers=headers, params=params, json=json_body)
                if res.status_code == 401 and use_login:
                    # Session expired; re-authenticate once.
                    self._cookies = None
                    err = await self._login(client)
                    if err:
                        return {"ok": False, "error": err}
                    if self._csrf_token and method in _WRITE_METHODS:
                        headers["X-Csrf-Token"] = self._csrf_token
                    res = await client.request(method, url, headers=headers, params=params, json=json_body)
        except httpx.RequestError as exc:
            logger.warning("%s %s failed: %s", method, path, exc)
            return {"ok": False, "error": f"Could not reach UniFi controller at {s.host}: {exc}"}

        if res.status_code >= 400:
            return {"ok": False, "error": f"UniFi API returned HTTP {res.status_code}: {res.text[:400]}"}

        try:
            payload = res.json()
        except ValueError:
            return {"ok": True, "data": res.text}

        if isinstance(payload, dict) and "data" in payload:
            return {"ok": True, "data": payload["data"]}
        return {"ok": True, "data": payload}
