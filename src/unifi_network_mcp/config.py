"""Settings for the UniFi MCP server, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

ControllerType = Literal["auto", "unifi_os", "classic"]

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


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env(name, default=str(default)))
    except ValueError:
        return default


def _env_list(name: str) -> tuple[str, ...]:
    return tuple(p.strip() for p in _env(name).split(",") if p.strip())


@dataclass(frozen=True)
class UniFiSettings:
    host: str = "https://localhost:8443"
    site: str = "default"
    api_key: str = ""
    username: str = ""
    password: str = ""
    controller_type: ControllerType = "auto"
    verify_ssl: bool = False
    ca_bundle: str = ""
    safe_mode: bool = True
    read_only: bool = False
    redact_secrets: bool = True
    timeout: float = 15.0
    confirm_ttl: float = 300.0
    api_request_allow: tuple[str, ...] = field(default_factory=tuple)
    api_request_deny: tuple[str, ...] = field(default_factory=tuple)

    @property
    def has_credentials(self) -> bool:
        return bool(self.api_key or self.has_login)

    @property
    def has_login(self) -> bool:
        return bool(self.username and self.password)

    @property
    def tls_verify(self) -> bool | str:
        """Value for httpx `verify`: a CA bundle path when given, else the boolean setting."""
        return self.ca_bundle or self.verify_ssl

    @classmethod
    def from_env(cls) -> UniFiSettings:
        """Build settings from UNIFI_* variables (FREJA_UNIFI_* also accepted)."""
        ctype = _env("UNIFI_CONTROLLER_TYPE", default="auto").lower()
        if ctype not in ("auto", "unifi_os", "classic"):
            ctype = "auto"
        return cls(
            host=_env("UNIFI_HOST", "FREJA_UNIFI_HOST", default="https://localhost:8443").rstrip("/"),
            site=_env("UNIFI_SITE", "FREJA_UNIFI_SITE", default="default") or "default",
            api_key=_env("UNIFI_API_KEY", "FREJA_UNIFI_API_KEY"),
            username=_env("UNIFI_USERNAME", "FREJA_UNIFI_USERNAME"),
            password=_env("UNIFI_PASSWORD", "FREJA_UNIFI_PASSWORD"),
            controller_type=ctype,  # type: ignore[arg-type]
            verify_ssl=_env_bool("UNIFI_VERIFY_SSL", "FREJA_UNIFI_VERIFY_SSL", default=False),
            ca_bundle=_env("UNIFI_CA_BUNDLE"),
            safe_mode=_env_bool("UNIFI_SAFE_MODE", "FREJA_UNIFI_SAFE_MODE", default=True),
            read_only=_env_bool("UNIFI_READ_ONLY", default=False),
            redact_secrets=_env_bool("UNIFI_REDACT_SECRETS", default=True),
            timeout=_env_float("UNIFI_TIMEOUT", 15.0),
            confirm_ttl=_env_float("UNIFI_CONFIRM_TTL", 300.0),
            api_request_allow=_env_list("UNIFI_API_REQUEST_ALLOW"),
            api_request_deny=_env_list("UNIFI_API_REQUEST_DENY"),
        )
