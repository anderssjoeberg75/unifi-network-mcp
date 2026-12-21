"""Detect actionable issues in UniFi devices and alarms."""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def detect_unifi_issues(
    devices: List[Dict[str, Any]],
    alarms: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Return findings for devices awaiting adoption, offline, upgradable or under high load,
    plus unarchived alarms. Each finding has id, severity, summary, suggested_actions, details."""
    findings: List[Dict[str, Any]] = []

    for dev in devices or []:
        if not isinstance(dev, dict):
            continue
        mac = str(dev.get("mac") or "").strip().lower()
        name = dev.get("name") or dev.get("model") or mac or "unknown-device"
        model = dev.get("model") or ""
        ip = dev.get("ip") or ""
        state = dev.get("state")
        adopted = dev.get("adopted", True)

        if not adopted or state == 2:
            findings.append(
                {
                    "id": f"unifi_adopt:{mac or name}",
                    "severity": "medium",
                    "summary": f"UniFi device '{name}' ({model}, {ip}) is awaiting adoption (MAC {mac}).",
                    "suggested_actions": [
                        f"Adopt '{name}' via unifi_device_command(command='adopt', mac='{mac}').",
                    ],
                    "details": {"mac": mac, "name": name, "ip": ip, "model": model},
                }
            )
            continue

        if state is not None and state != 1:
            findings.append(
                {
                    "id": f"unifi_offline:{mac or name}",
                    "severity": "high",
                    "summary": f"UniFi device '{name}' ({model}, {ip}) is offline/disconnected (state={state}).",
                    "suggested_actions": [
                        f"Check PoE power and ethernet uplink for '{name}' ({ip}).",
                        f"If unreachable or hung, restart it via unifi_device_command(command='restart', mac='{mac}').",
                    ],
                    "details": {"mac": mac, "name": name, "ip": ip, "state": state},
                }
            )

        if dev.get("upgradable"):
            cur = dev.get("version") or "unknown"
            nxt = dev.get("upgrade_to_firmware") or "latest"
            findings.append(
                {
                    "id": f"unifi_upgrade:{mac or name}:{nxt}",
                    "severity": "low",
                    "summary": f"Firmware update available for UniFi device '{name}': {cur} -> {nxt}.",
                    "suggested_actions": [
                        f"Upgrade '{name}' via unifi_device_command(command='upgrade', mac='{mac}').",
                    ],
                    "details": {"mac": mac, "name": name, "current": cur, "target": nxt},
                }
            )

        stats = dev.get("system-stats") or {}
        try:
            cpu = float(stats.get("cpu") or 0)
            mem = float(stats.get("mem") or 0)
        except (TypeError, ValueError):
            cpu = mem = 0.0
        if cpu >= 85.0 or mem >= 90.0:
            findings.append(
                {
                    "id": f"unifi_load:{mac or name}",
                    "severity": "medium",
                    "summary": f"High resource usage on UniFi device '{name}' (CPU {cpu:.0f}%, RAM {mem:.0f}%).",
                    "suggested_actions": [
                        f"Inspect clients/traffic on '{name}' or restart it via "
                        f"unifi_device_command(command='restart', mac='{mac}').",
                    ],
                    "details": {"mac": mac, "name": name, "cpu": cpu, "mem": mem},
                }
            )

    for alarm in alarms or []:
        if not isinstance(alarm, dict) or alarm.get("archived"):
            continue
        aid = str(alarm.get("_id") or alarm.get("id") or alarm.get("key") or "")
        if not aid:
            continue
        msg = alarm.get("msg") or alarm.get("key") or "UniFi alarm triggered"
        findings.append(
            {
                "id": f"unifi_alarm:{aid}",
                "severity": "medium",
                "summary": f"UniFi alarm: {msg}",
                "suggested_actions": [
                    "Inspect the affected device/clients via unifi_query and archive or remediate the alarm.",
                ],
                "details": alarm,
            }
        )

    return findings
