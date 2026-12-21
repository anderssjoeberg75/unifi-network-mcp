"""Input validation: MAC addresses, object IDs, API paths and the api_request policy."""

from __future__ import annotations

import re
from typing import Iterable, Optional

_MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?)[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}$")
_OBJECT_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SAFE_PATH_RE = re.compile(r"^/[A-Za-z0-9/_\-.:]+$")
_SITE_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")

ALLOWED_PREFIXES = ("/integration/v1/", "/api/s/")

# api_request may never touch these (relative to /api/s/{site}/): admins and sites,
# controller reboot/shutdown, backups/restore, SSH credentials and controller-wide settings.
DEFAULT_DENY_PATTERNS = (
    r"^/api/s/[^/]+/cmd/sitemgr",
    r"^/api/s/[^/]+/cmd/system",
    r"^/api/s/[^/]+/cmd/backup",
    r"^/api/s/[^/]+/rest/admin",
    r"^/api/s/[^/]+/(?:rest|set)/setting/mgmt",
    r"^/api/s/[^/]+/(?:rest|set)/setting/super_",
)


def normalize_mac(value: Optional[str]) -> Optional[str]:
    """Return the MAC as lower-case aa:bb:cc:dd:ee:ff, or None when it is not a MAC."""
    mac = str(value or "").strip().lower()
    if not _MAC_RE.match(mac):
        return None
    hexdigits = re.sub(r"[^0-9a-f]", "", mac)
    return ":".join(hexdigits[i : i + 2] for i in range(0, 12, 2))


def is_object_id(value: Optional[str]) -> bool:
    """UniFi config IDs are 24-char hex (Mongo ObjectId); the Integration API uses UUIDs."""
    v = str(value or "")
    return bool(_OBJECT_ID_RE.match(v) or _UUID_RE.match(v))


def is_valid_site(value: str) -> bool:
    return bool(_SITE_RE.match(value))


def is_allowed_path(endpoint: str) -> bool:
    """Only the Integration API and the site-scoped classic API, with no traversal or tricks."""
    if not endpoint.startswith(ALLOWED_PREFIXES):
        return False
    if not _SAFE_PATH_RE.match(endpoint):
        return False  # rejects %, ?, #, backslashes, whitespace
    if "//" in endpoint:
        return False
    return all(seg not in (".", "..") for seg in endpoint.split("/"))


def api_request_block_reason(
    endpoint: str,
    allow: Iterable[str] = (),
    deny: Iterable[str] = (),
) -> Optional[str]:
    """Return why a write to `endpoint` is refused, or None when it is allowed."""
    if not is_allowed_path(endpoint):
        return "endpoint must start with '/integration/v1/' or '/api/s/' and contain no '..', '//', '%', '?' or '#'."
    for pattern in (*DEFAULT_DENY_PATTERNS, *deny):
        if re.search(pattern, endpoint):
            return f"endpoint '{endpoint}' is blocked by the api_request policy (pattern {pattern!r})."
    allow = tuple(allow)
    if allow and not any(endpoint.startswith(p) for p in allow):
        return f"endpoint '{endpoint}' is not in UNIFI_API_REQUEST_ALLOW."
    return None
