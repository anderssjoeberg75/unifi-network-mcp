"""Compact views of large UniFi responses so they fit an LLM's context."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

DEVICE_STATES = {
    0: "offline",
    1: "connected",
    2: "pending_adoption",
    4: "upgrading",
    5: "provisioning",
    6: "heartbeat_missed",
    7: "adopting",
    9: "adoption_failed",
    10: "isolated",
    11: "isolated",
}

DEFAULT_LIMIT = 50
MAX_LIMIT = 500


def _pick(src: Dict[str, Any], keys: List[str]) -> Dict[str, Any]:
    return {k: src[k] for k in keys if k in src and src[k] not in (None, "")}


def summarize_device(d: Dict[str, Any]) -> Dict[str, Any]:
    out = _pick(
        d,
        [
            "_id",
            "mac",
            "name",
            "model",
            "type",
            "ip",
            "version",
            "adopted",
            "upgradable",
            "upgrade_to_firmware",
            "uptime",
            "num_sta",
        ],
    )
    # Integration API shape
    out.update(_pick(d, ["id", "macAddress", "ipAddress", "firmwareVersion"]))
    state = d.get("state")
    if state is not None:
        out["state"] = DEVICE_STATES.get(state, state) if isinstance(state, int) else state
    stats = d.get("system-stats") or {}
    if isinstance(stats, dict):
        for k in ("cpu", "mem"):
            if stats.get(k) not in (None, ""):
                out[k] = stats[k]
    return out


def summarize_client(c: Dict[str, Any]) -> Dict[str, Any]:
    out = _pick(
        c,
        [
            "mac",
            "hostname",
            "name",
            "ip",
            "network",
            "essid",
            "ap_mac",
            "sw_mac",
            "sw_port",
            "is_wired",
            "is_guest",
            "rssi",
            "signal",
            "uptime",
            "tx_bytes",
            "rx_bytes",
            "blocked",
            "oui",
        ],
    )
    return out


def summarize_wlan(w: Dict[str, Any]) -> Dict[str, Any]:
    return _pick(
        w,
        [
            "_id",
            "name",
            "enabled",
            "security",
            "wpa_mode",
            "networkconf_id",
            "usergroup_id",
            "is_guest",
            "hide_ssid",
            "wlan_band",
            "wlan_bands",
        ],
    )


def summarize_network(n: Dict[str, Any]) -> Dict[str, Any]:
    return _pick(
        n,
        [
            "_id",
            "name",
            "purpose",
            "vlan",
            "vlan_enabled",
            "ip_subnet",
            "dhcpd_enabled",
            "dhcpd_start",
            "dhcpd_stop",
            "enabled",
            "networkgroup",
        ],
    )


def summarize_alarm(a: Dict[str, Any]) -> Dict[str, Any]:
    return _pick(a, ["_id", "key", "msg", "datetime", "time", "archived", "subsystem", "ap", "gw", "sw"])


SUMMARIZERS: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
    "devices": summarize_device,
    "clients": summarize_client,
    "wlans": summarize_wlan,
    "networks": summarize_network,
    "alerts": summarize_alarm,
}

_SEARCH_FIELDS = ("name", "hostname", "mac", "macAddress", "ip", "ipAddress", "model", "essid", "key", "msg", "oui")


def _matches(item: Dict[str, Any], needle: str) -> bool:
    return any(needle in str(item.get(f) or "").lower() for f in _SEARCH_FIELDS)


def shape_list(
    data: Any,
    kind: Optional[str],
    detail: bool = False,
    search: Optional[str] = None,
    limit: Optional[int] = None,
) -> Any:
    """Filter, summarize and cap a list response; other data passes through unchanged."""
    if not isinstance(data, list):
        return data
    items = [x for x in data if isinstance(x, dict)]
    if search:
        needle = search.strip().lower()
        items = [x for x in items if _matches(x, needle)]
    total = len(items)
    n = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    items = items[:n]
    if not detail and kind in SUMMARIZERS:
        items = [SUMMARIZERS[kind](x) for x in items]
    return {"total": total, "returned": len(items), "truncated": total > len(items), "items": items}
