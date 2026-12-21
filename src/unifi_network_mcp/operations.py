"""Tool logic, independent of the MCP transport so it can be tested and reused."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional

from .client import UniFiClient
from .confirm import ConfirmationStore
from .health import detect_unifi_issues
from .redact import redact
from .summarize import shape_list
from .validation import api_request_block_reason, is_allowed_path, is_object_id, is_valid_site, normalize_mac

Result = Dict[str, Any]
# Asks the user to approve a change: returns True (approved), False (declined) or None (cannot ask).
Approver = Callable[[str], Awaitable[Optional[bool]]]

QUERY_ACTIONS = ("system_status", "devices", "clients", "wlans", "networks", "alerts", "api_get")
DEVICE_COMMANDS = {
    "adopt": "adopt",
    "restart": "restart",
    "upgrade": "upgrade",
    "locate_on": "set-locate",
    "locate_off": "unset-locate",
}
CLIENT_COMMANDS = {"block": "block-sta", "unblock": "unblock-sta", "reconnect": "kick-sta"}


def _err(msg: str) -> Result:
    return {"ok": False, "error": msg}


@dataclass
class UniFiOperations:
    client: UniFiClient
    confirmations: ConfirmationStore

    @property
    def settings(self):
        return self.client.settings

    def _site(self) -> Optional[str]:
        site = self.settings.site
        return site if is_valid_site(site) else None

    def _clean(self, res: Result) -> Result:
        if res.get("ok") and self.settings.redact_secrets:
            return {**res, "data": redact(res.get("data"))}
        return res

    # -- reads ----------------------------------------------------------------------
    async def query(
        self,
        action: str,
        endpoint: Optional[str] = None,
        params: Optional[Dict[str, Any]] = None,
        detail: bool = False,
        search: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Result:
        site = self._site()
        if site is None:
            return _err(f"Invalid UNIFI_SITE '{self.settings.site}'.")

        if action == "system_status":
            status_res = await self.client.request("GET", "/status")
            health_res = await self.client.request("GET", f"/api/s/{site}/stat/health")
            if not status_res.get("ok") and not health_res.get("ok"):
                return health_res
            return self._clean(
                {
                    "ok": True,
                    "data": {
                        "controller": status_res.get("data")
                        if status_res.get("ok")
                        else {"error": status_res.get("error")},
                        "health": health_res.get("data")
                        if health_res.get("ok")
                        else {"error": health_res.get("error")},
                    },
                }
            )

        if action == "devices":
            res = await self.client.request("GET", f"/api/s/{site}/stat/device")
            if not res.get("ok") and self.settings.api_key:
                res = await self._integration_devices(site)
        elif action == "clients":
            res = await self.client.request("GET", f"/api/s/{site}/stat/sta")
        elif action == "wlans":
            res = await self.client.request("GET", f"/api/s/{site}/rest/wlanconf")
        elif action == "networks":
            res = await self.client.request("GET", f"/api/s/{site}/rest/networkconf")
        elif action == "alerts":
            res = await self.client.request("GET", f"/api/s/{site}/stat/alarm")
        elif action == "api_get":
            endpoint = str(endpoint or "").strip()
            if not is_allowed_path(endpoint):
                return _err(
                    "'api_get' requires a path starting with '/integration/v1/' or '/api/s/' "
                    "without '..', '//', '%', '?' or '#'. Pass query parameters in params."
                )
            res = await self.client.request("GET", endpoint, params=params if isinstance(params, dict) else None)
            res = self._clean(res)
            if res.get("ok"):
                res["data"] = shape_list(res["data"], None, detail=True, search=search, limit=limit)
            return res
        else:
            return _err(f"Unknown action '{action}'. Use one of: {', '.join(QUERY_ACTIONS)}.")

        res = self._clean(res)
        if res.get("ok"):
            res["data"] = shape_list(res["data"], action, detail=detail, search=search, limit=limit)
        return res

    async def _integration_devices(self, site: str) -> Result:
        """List devices via the Integration API: resolve the site's UUID, then list its devices."""
        sites = await self.client.request("GET", "/integration/v1/sites")
        if not sites.get("ok"):
            return sites
        raw = sites.get("data")
        entries: list = raw if isinstance(raw, list) else []
        match = next((s for s in entries if isinstance(s, dict) and s.get("internalReference") == site), None)
        if match is None and len(entries) == 1:
            match = entries[0]
        site_id = match.get("id") if isinstance(match, dict) else None
        if not site_id or not is_object_id(site_id):
            return _err(f"Could not find site '{site}' in the Integration API.")
        return await self.client.request("GET", f"/integration/v1/sites/{site_id}/devices", params={"limit": 200})

    async def health_check(self) -> Result:
        if not self.settings.has_credentials:
            return _err("UniFi credentials are not configured.")
        site = self._site()
        if site is None:
            return _err(f"Invalid UNIFI_SITE '{self.settings.site}'.")
        dev_res = await self.client.request("GET", f"/api/s/{site}/stat/device")
        if not dev_res.get("ok"):
            return dev_res
        raw_devices = dev_res.get("data")
        devices: list = raw_devices if isinstance(raw_devices, list) else []
        alarm_res = await self.client.request("GET", f"/api/s/{site}/stat/alarm", params={"archived": "false"})
        raw_alarms = alarm_res.get("data")
        alarms: list = raw_alarms if alarm_res.get("ok") and isinstance(raw_alarms, list) else []
        findings = detect_unifi_issues(devices, alarms=alarms)
        return self._clean(
            {
                "ok": True,
                "data": {
                    "device_count": len(devices),
                    "open_alarm_count": len([a for a in alarms if isinstance(a, dict) and not a.get("archived")]),
                    "findings": findings,
                    "alarms_error": None if alarm_res.get("ok") else alarm_res.get("error"),
                },
            }
        )

    # -- writes ---------------------------------------------------------------------
    async def _guarded(
        self,
        action: str,
        payload: Dict[str, Any],
        describe: str,
        run: Callable[[], Awaitable[Result]],
        confirm_token: Optional[str],
        approve: Optional[Approver],
    ) -> Result:
        """Run a write only when safe mode is off, the token matches, or the user approves it."""
        if self.settings.read_only:
            return _err("The server is in read-only mode (UNIFI_READ_ONLY=true).")
        if not self.settings.safe_mode:
            return await run()
        if confirm_token:
            reason = self.confirmations.consume(confirm_token, action, payload)
            if reason:
                return _err(reason)
            return await run()
        if approve is not None:
            approved = await approve(f"Allow this UniFi change? {describe}")
            if approved is True:
                return await run()
            if approved is False:
                return _err("The user declined the change.")
        return {
            "ok": True,
            "data": {
                "status": "confirmation_required",
                "action": action,
                "preview": payload,
                "description": describe,
                "confirm_token": self.confirmations.issue(action, payload),
                "message": (
                    "Nothing was changed. Show this preview to the user and ask them to approve it. Only if they "
                    "do, call the same tool again with identical arguments plus this confirm_token "
                    f"(valid {int(self.settings.confirm_ttl)} s, single use)."
                ),
            },
        }

    async def device_command(
        self, command: str, mac: Optional[str], confirm_token: Optional[str] = None, approve: Optional[Approver] = None
    ) -> Result:
        site = self._site()
        if site is None:
            return _err(f"Invalid UNIFI_SITE '{self.settings.site}'.")
        if command not in DEVICE_COMMANDS:
            return _err(f"Unknown command '{command}'. Use one of: {', '.join(DEVICE_COMMANDS)}.")
        norm = normalize_mac(mac)
        if not norm:
            return _err(f"Invalid MAC address '{mac}'.")
        body = {"cmd": DEVICE_COMMANDS[command], "mac": norm}
        return await self._guarded(
            f"device_{command}",
            body,
            f"{command} device {norm}",
            lambda: self.client.request("POST", f"/api/s/{site}/cmd/devmgr", json_body=body),
            confirm_token,
            approve,
        )

    async def client_command(
        self, command: str, mac: Optional[str], confirm_token: Optional[str] = None, approve: Optional[Approver] = None
    ) -> Result:
        site = self._site()
        if site is None:
            return _err(f"Invalid UNIFI_SITE '{self.settings.site}'.")
        if command not in CLIENT_COMMANDS:
            return _err(f"Unknown command '{command}'. Use one of: {', '.join(CLIENT_COMMANDS)}.")
        norm = normalize_mac(mac)
        if not norm:
            return _err(f"Invalid MAC address '{mac}'.")
        body = {"cmd": CLIENT_COMMANDS[command], "mac": norm}
        return await self._guarded(
            f"client_{command}",
            body,
            f"{command} client {norm}",
            lambda: self.client.request("POST", f"/api/s/{site}/cmd/stamgr", json_body=body),
            confirm_token,
            approve,
        )

    async def set_wlan_enabled(
        self,
        wlan_id: Optional[str],
        enabled: Optional[bool],
        confirm_token: Optional[str] = None,
        approve: Optional[Approver] = None,
    ) -> Result:
        site = self._site()
        if site is None:
            return _err(f"Invalid UNIFI_SITE '{self.settings.site}'.")
        wlan_id = str(wlan_id or "").strip()
        if not is_object_id(wlan_id):
            return _err(
                f"Invalid wlan_id '{wlan_id}': expected the WLAN's 24-character hex _id "
                "from unifi_query(action='wlans')."
            )
        if enabled is None:
            return _err("'enabled' is required.")
        payload = {"wlan_id": wlan_id, "enabled": bool(enabled)}
        return await self._guarded(
            "set_wlan_enabled",
            payload,
            f"{'enable' if enabled else 'disable'} WLAN {wlan_id}",
            lambda: self.client.request(
                "PUT", f"/api/s/{site}/rest/wlanconf/{wlan_id}", json_body={"enabled": bool(enabled)}
            ),
            confirm_token,
            approve,
        )

    async def api_request(
        self,
        method: Optional[str],
        endpoint: Optional[str],
        payload: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        confirm_token: Optional[str] = None,
        approve: Optional[Approver] = None,
    ) -> Result:
        method = str(method or "").strip().upper()
        endpoint = str(endpoint or "").strip()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return _err("method must be POST, PUT, PATCH, or DELETE.")
        reason = api_request_block_reason(endpoint, self.settings.api_request_allow, self.settings.api_request_deny)
        if reason:
            return _err(reason)
        body = payload if isinstance(payload, dict) else None
        qp = params if isinstance(params, dict) else None
        preview = {"method": method, "endpoint": endpoint, "payload": body, "params": qp}
        return await self._guarded(
            "api_request",
            preview,
            f"{method} {endpoint}",
            lambda: self.client.request(method, endpoint, params=qp, json_body=body),
            confirm_token,
            approve,
        )
