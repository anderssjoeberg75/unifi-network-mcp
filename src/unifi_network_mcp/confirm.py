"""Single-use confirmation tokens bound to an exact action and payload."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from typing import Any, Callable, Dict, Optional


class ConfirmationStore:
    """Issue tokens on preview; a write runs only with a fresh token for the same action+payload."""

    def __init__(self, ttl: float = 300.0, clock: Callable[[], float] = time.time) -> None:
        self._key = secrets.token_bytes(32)
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._used: Dict[str, float] = {}

    @staticmethod
    def _canonical(action: str, payload: Dict[str, Any]) -> str:
        return json.dumps({"action": action, "payload": payload}, sort_keys=True, separators=(",", ":"), default=str)

    def _sign(self, expiry: int, nonce: str, action: str, payload: Dict[str, Any]) -> str:
        msg = f"{expiry}.{nonce}.{self._canonical(action, payload)}".encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:32]

    def issue(self, action: str, payload: Dict[str, Any]) -> str:
        expiry = int(self._clock() + self._ttl)
        nonce = secrets.token_hex(8)
        return f"{expiry}.{nonce}.{self._sign(expiry, nonce, action, payload)}"

    def consume(self, token: str, action: str, payload: Dict[str, Any]) -> Optional[str]:
        """Return None when the token is valid (and mark it used atomically), else the reason it is not."""
        try:
            expiry_s, nonce, sig = token.split(".")
            expiry = int(expiry_s)
        except (ValueError, AttributeError):
            return "malformed confirm_token."
        if not hmac.compare_digest(sig, self._sign(expiry, nonce, action, payload)):
            return "confirm_token does not match this action and payload; preview it again."
        with self._lock:
            now = self._clock()
            expired = [n for n, exp in self._used.items() if exp <= now]
            for n in expired:
                del self._used[n]
            if expiry < now:
                return "confirm_token has expired; preview the action again."
            if nonce in self._used:
                return "confirm_token was already used; preview the action again."
            self._used[nonce] = float(expiry)
            return None
