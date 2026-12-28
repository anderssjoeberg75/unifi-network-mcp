"""Security regression tests for #2 (ConfirmationStore TOCTOU race condition)
and #42 (preventing credential header leakage via httpx/httpcore DEBUG logging).
"""

from __future__ import annotations

import logging
import threading
import time

from unifi_network_mcp.confirm import ConfirmationStore


def test_confirmation_store_consume_is_atomic_across_concurrent_threads_issue_2():
    """#2: Two threads racing through `ConfirmationStore.consume()` with the exact same
    single-use token must never both succeed (TOCTOU double-consumption / lost update)."""
    t1_in_consume = threading.Event()
    t2_finished = threading.Event()
    call_count = 0

    def racing_clock() -> float:
        nonlocal call_count
        call_count += 1
        now = 1000.0
        # Call 1 is issue(); call 2 is Thread 1 entering consume().
        if call_count == 2:
            t1_in_consume.set()
            # Yield so Thread 2 can interleave if consume() is not serialized by a lock.
            t2_finished.wait(timeout=0.15)
        return now

    store = ConfirmationStore(ttl=60.0, clock=racing_clock)
    payload = {"cmd": "restart", "mac": "aa:bb:cc:00:00:01"}
    token = store.issue("device_restart", payload)

    results: list[str | None] = []

    def worker1() -> None:
        results.append(store.consume(token, "device_restart", payload))

    def worker2() -> None:
        assert t1_in_consume.wait(timeout=2.0)
        results.append(store.consume(token, "device_restart", payload))
        t2_finished.set()

    t1 = threading.Thread(target=worker1)
    t2 = threading.Thread(target=worker2)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert len(results) == 2
    assert results.count(None) == 1, f"Expected exactly 1 successful consume, got {results}"
    assert any(r and "already used" in r for r in results)
    # Replaying the token after both threads finish must still be rejected (no lost update).
    replay = store.consume(token, "device_restart", payload)
    assert replay is not None and "already used" in replay


def test_confirmation_store_dict_pruning_never_drops_concurrent_nonce_issue_2():
    """#2: Thread 1 pruning `_used` concurrently with Thread 2 consuming a different token
    must never lose Thread 2's nonce (previously `self._used = {...}` lost concurrent updates)."""
    t1_mid_prune = threading.Event()
    t2_finished = threading.Event()
    store = ConfirmationStore(ttl=60.0)
    tok1 = store.issue("a", {"i": 1})
    tok2 = store.issue("a", {"i": 2})

    class _RacingDict(dict):
        def items(self):
            snap = list(super().items())
            if not t1_mid_prune.is_set():
                t1_mid_prune.set()
                t2_finished.wait(timeout=0.15)
            return snap

    store._used = _RacingDict()

    def worker1() -> None:
        assert store.consume(tok1, "a", {"i": 1}) is None

    def worker2() -> None:
        assert t1_mid_prune.wait(timeout=2.0)
        assert store.consume(tok2, "a", {"i": 2}) is None
        t2_finished.set()

    t1 = threading.Thread(target=worker1)
    t2 = threading.Thread(target=worker2)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    # Replaying tok2 MUST be rejected!
    replay = store.consume(tok2, "a", {"i": 2})
    assert replay is not None and "already used" in replay


def test_confirmation_store_parallel_distinct_tokens_never_lose_used_nonces_issue_2():
    """#2: Concurrent `consume()` calls with distinct tokens must not drop recorded nonces
    via non-atomic dictionary rebinding."""
    store = ConfirmationStore(ttl=60.0)
    count = 32
    tokens = [store.issue("a", {"i": i}) for i in range(count)]
    start = threading.Barrier(count, timeout=2.0)
    first_pass: list[str | None] = [None] * count

    def worker(idx: int) -> None:
        start.wait()
        first_pass[idx] = store.consume(tokens[idx], "a", {"i": idx})

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert all(r is None for r in first_pass)
    # Every single token must remain marked as used (no lost updates).
    for i, tok in enumerate(tokens):
        res = store.consume(tok, "a", {"i": i})
        assert res is not None and "already used" in res


def test_confirmation_store_same_token_high_contention_issue_2():
    """#2: Under 16-thread contention on a single token, strictly one caller succeeds."""
    store = ConfirmationStore(ttl=60.0)
    token = store.issue("a", {"k": "v"})
    n = 16
    start = threading.Barrier(n, timeout=2.0)
    results: list[str | None] = []
    lock = threading.Lock()

    def worker() -> None:
        start.wait()
        r = store.consume(token, "a", {"k": "v"})
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5.0)

    assert len(results) == n
    assert results.count(None) == 1


def test_confirmation_store_prunes_expired_nonces_in_place_issue_2():
    """Expired nonces are still pruned without affecting active tokens."""
    now = [time.time()]
    store = ConfirmationStore(ttl=10.0, clock=lambda: now[0])
    t1 = store.issue("a", {"i": 1})
    assert store.consume(t1, "a", {"i": 1}) is None
    now[0] += 11.0
    t2 = store.issue("a", {"i": 2})
    assert store.consume(t2, "a", {"i": 2}) is None
    assert len(store._used) == 1


def test_configure_logging_clamps_httpx_and_rejects_invalid_levels_issue_42():
    """#42: Even when UNIFI_LOG_LEVEL=DEBUG, httpx and httpcore stay at WARNING so
    X-API-KEY / Cookie / Authorization headers are never leaked to stderr logs."""
    from unifi_network_mcp.server import configure_logging

    level = configure_logging("DEBUG")
    assert level == "DEBUG"
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING

    # Unknown log level safely falls back to INFO rather than accepting arbitrary strings
    assert configure_logging("INVALID_LEVEL") == "INFO"
