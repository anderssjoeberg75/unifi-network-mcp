"""Settings for the UniFi MCP server, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

_TRUE = {"1", "true", "yes", "on"}


def _env(*names: str, default: str = "") -> str:
    for name in names:
        val = os.environ.get(name)
        if val is not None and val.strip() != "":
            return val.strip()
    return default


def _env_bool(*names: str, default: bool) -> bool:
    raw = _env(*names)
    if raw == "":
        return default
    return raw.lower() in _TRUE


@dataclass(frozen=True)
class UniFiSettings:
    host: str = "https://localhost:8443"
    site: str = "default"
    api_key: str = ""
    username: str = ""
    password: str = ""
    verify_ssl: bool = False
    safe_mode: bool = True
    timeout: float = 15.0

    @property
    def has_credentials(self) -> bool:
        return bool(self.api_key or (self.username and self.password))

    @classmethod
    def from_env(cls) -> "UniFiSettings":
        """Build settings from UNIFI_* variables (FREJA_UNIFI_* also accepted)."""
        timeout_raw = _env("UNIFI_TIMEOUT", default="15")
        try:
            timeout = float(timeout_raw)
        except ValueError:
            timeout = 15.0
        return cls(
            host=_env("UNIFI_HOST", "FREJA_UNIFI_HOST", default="https://localhost:8443").rstrip("/"),
            site=_env("UNIFI_SITE", "FREJA_UNIFI_SITE", default="default") or "default",
            api_key=_env("UNIFI_API_KEY", "FREJA_UNIFI_API_KEY"),
            username=_env("UNIFI_USERNAME", "FREJA_UNIFI_USERNAME"),
            password=_env("UNIFI_PASSWORD", "FREJA_UNIFI_PASSWORD"),
            verify_ssl=_env_bool("UNIFI_VERIFY_SSL", "FREJA_UNIFI_VERIFY_SSL", default=False),
            safe_mode=_env_bool("UNIFI_SAFE_MODE", "FREJA_UNIFI_SAFE_MODE", default=True),
            timeout=timeout,
        )
