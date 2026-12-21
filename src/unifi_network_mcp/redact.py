"""Remove secrets (Wi-Fi passphrases, RADIUS/VPN secrets, SSH passwords, keys) from API data."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "***redacted***"

# UniFi prefixes private fields with "x_" (x_passphrase, x_password, x_secret, x_authkey, ...).
_SECRET_KEY_RE = re.compile(
    r"^x_|(^|_)pass(word|phrase)?$|passphrase|secret|psk|private_?key|token|authkey|(^|_)key$",
    re.IGNORECASE,
)
# Keys that match the pattern but are not secrets.
_NOT_SECRET = {"wpa_psk_radius", "x_has_ssh_hostkey"}


def redact(value: Any) -> Any:
    """Return a copy of `value` with secret-looking fields replaced by REDACTED."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if (
                isinstance(k, str)
                and k not in _NOT_SECRET
                and _SECRET_KEY_RE.search(k)
                and not isinstance(v, (bool, dict, list))
            ):
                out[k] = REDACTED if v not in (None, "") else v
            else:
                out[k] = redact(v)
        return out
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value
