"""Per-tenant/per-user sliding-window rate limiter (in-process, bounded memory with stale-key eviction).

The *daily token budget* is enforced from the durable audit log (multi-replica safe); the
per-minute limiter is per-process — front the gateway with an ingress limiter for global limits.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable


class RateLimiter:
    def __init__(
        self,
        window_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        self.window = window_seconds
        self._clock = clock
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _evict_stale_locked(self, now: float) -> None:
        stale = [k for k, q in self._hits.items() if not q or now - q[-1] >= self.window]
        for k in stale:
            self._hits.pop(k, None)
        if len(self._hits) > self._max_keys:
            # Drop oldest-active keys first to keep memory strictly bounded
            ordered = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
            for k, _ in ordered[: len(self._hits) - self._max_keys]:
                self._hits.pop(k, None)

    def check(self, key: str, limit: int) -> tuple[bool, float]:
        """Record a hit. Returns ``(allowed, retry_after_seconds)``."""
        now = self._clock()
        with self._lock:
            if len(self._hits) >= self._max_keys:
                self._evict_stale_locked(now)
            q = self._hits[key]
            while q and now - q[0] >= self.window:
                q.popleft()
            if len(q) >= limit:
                return False, max(0.0, self.window - (now - q[0]))
            q.append(now)
            return True, 0.0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
