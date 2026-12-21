"""Tool logic, independent of the MCP transport so it can be tested and reused."""

from __future__ import annotations

from typing import Any, Dict, Optional

from .client import UniFiClient, is_allowed_path
from .health import detect_unifi_issues

QUERY_ACTIONS = ("system_status", "devices", "clients", "wlans", "networks", "alerts", "api_get")
MANAGE_ACTIONS = (
    "adopt_device",
    "restart_device",
    "upgrade_device",
    "locate_device",
    "block_client",
    "unblock_client",
    "reconnect_client",
    "set_wlan_enabled",
    "api_request",
)

_DEV_CMDS = {"adopt_device": "adopt", "restart_device": "restart", "upgrade_device": "upgrade"}
_STA_CMDS = {"block_client": "block-sta", "unblock_client": "unblock-sta", "reconnect_client": "kick-sta"}


def _preview(action: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "ok": True,
        "data": {
            "status": "confirmation_required",
            "action": action,
            "preview": payload,
            "message": f"Safe mode is enabled. Ask the user to confirm, then re-run '{action}' with confirm=true.",
        },
    }


async def query(
    client: UniFiClient,
    action: str,
    endpoint: Optional[str] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    site = client.settings.site

    if action == "system_status":
        status_res = await client.request("GET", "/status")
        health_res = await client.request("GET", f"/api/s/{site}/stat/health")
        if not status_res.get("ok") and not health_res.get("ok"):
            return health_res
        return {
            "ok": True,
            "data": {
                "controller": status_res.get("data") if status_res.get("ok") else {"error": status_res.get("error")},
                "health": health_res.get("data") if health_res.get("ok") else {"error": health_res.get("error")},
            },
        }

    if action == "devices":
        res = await client.request("GET", f"/api/s/{site}/stat/device")
        if not res.get("ok") and client.settings.api_key:
            return await client.request("GET", "/integration/v1/sites")
        return res

    simple = {
        "clients": f"/api/s/{site}/stat/sta",
        "wlans": f"/api/s/{site}/rest/wlanconf",
        "networks": f"/api/s/{site}/rest/networkconf",
        "alerts": f"/api/s/{site}/stat/alarm",
    }
    if action in simple:
        return await client.request("GET", simple[action])

    if action == "api_get":
        endpoint = str(endpoint or "").strip()
        if not is_allowed_path(endpoint):
            return {"ok": False, "error": "'api_get' requires a path starting with '/integration/v1/' or '/api/s/'."}
        return await client.request("GET", endpoint, params=params if isinstance(params, dict) else None)

    return {"ok": False, "error": f"Unknown action '{action}'. Use one of: {', '.join(QUERY_ACTIONS)}."}


async def manage(
    client: UniFiClient,
    action: str,
    mac: Optional[str] = None,
    wlan_id: Optional[str] = None,
    enabled: Optional[bool] = None,
    method: Optional[str] = None,
    endpoint: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
    confirm: bool = False,
) -> Dict[str, Any]:
    site = client.settings.site
    dry_run = client.settings.safe_mode and not confirm
    mac = str(mac or "").strip().lower()

    if action in _DEV_CMDS or action == "locate_device" or action in _STA_CMDS:
        if not mac:
            return {"ok": False, "error": f"'{action}' needs: mac."}
        if action in _DEV_CMDS:
            cmd, mgr = _DEV_CMDS[action], "devmgr"
        elif action == "locate_device":
            cmd, mgr = ("set-locate" if enabled is not False else "unset-locate"), "devmgr"
        else:
            cmd, mgr = _STA_CMDS[action], "stamgr"
        body = {"cmd": cmd, "mac": mac}
        if dry_run:
            return _preview(action, body)
        return await client.request("POST", f"/api/s/{site}/cmd/{mgr}", json_body=body)

    if action == "set_wlan_enabled":
        wlan_id = str(wlan_id or "").strip()
        if not wlan_id or enabled is None:
            return {"ok": False, "error": "'set_wlan_enabled' needs: wlan_id and enabled."}
        body = {"enabled": bool(enabled)}
        if dry_run:
            return _preview(action, {"wlan_id": wlan_id, **body})
        return await client.request("PUT", f"/api/s/{site}/rest/wlanconf/{wlan_id}", json_body=body)

    if action == "api_request":
        method = str(method or "").strip().upper()
        endpoint = str(endpoint or "").strip()
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return {"ok": False, "error": "'api_request' method must be POST, PUT, PATCH, or DELETE."}
        if not is_allowed_path(endpoint):
            return {"ok": False, "error": "'api_request' endpoint must start with '/integration/v1/' or '/api/s/'."}
        body = payload if isinstance(payload, dict) else None
        qp = params if isinstance(params, dict) else None
        if dry_run:
            return _preview(action, {"method": method, "endpoint": endpoint, "payload": body, "params": qp})
        return await client.request(method, endpoint, params=qp, json_body=body)

    return {"ok": False, "error": f"Unknown action '{action}'. Use one of: {', '.join(MANAGE_ACTIONS)}."}


async def health_check(client: UniFiClient) -> Dict[str, Any]:
    if not client.settings.has_credentials:
        return {"ok": False, "error": "UniFi credentials are not configured."}
    site = client.settings.site
    dev_res = await client.request("GET", f"/api/s/{site}/stat/device")
    if not dev_res.get("ok"):
        return dev_res
    devices = dev_res.get("data") if isinstance(dev_res.get("data"), list) else []
    alarm_res = await client.request("GET", f"/api/s/{site}/stat/alarm", params={"archived": "false"})
    alarms = alarm_res.get("data") if alarm_res.get("ok") and isinstance(alarm_res.get("data"), list) else []
    findings = detect_unifi_issues(devices, alarms=alarms)
    return {
        "ok": True,
        "data": {
            "device_count": len(devices),
            "open_alarm_count": len([a for a in alarms if isinstance(a, dict) and not a.get("archived")]),
            "findings": findings,
            "alarms_error": None if alarm_res.get("ok") else alarm_res.get("error"),
        },
    }
