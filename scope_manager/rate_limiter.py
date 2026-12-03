"""Per-target request pacing.

Each (program, host) pair gets evenly spaced request slots: with a limit of
2 requests/second, consecutive requests to the same host are >= 0.5 s apart,
no matter how many threads or async tasks are asking.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable


class RateLimiter:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._next_slot: dict[tuple, float] = {}
        self._lock = threading.Lock()

    def reserve(self, key: tuple, requests_per_second: float) -> float:
        """Book the next slot for `key`; return how many seconds to wait for it."""
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive")
        interval = 1.0 / requests_per_second
        with self._lock:
            now = self._clock()
            slot = max(now, self._next_slot.get(key, now))
            self._next_slot[key] = slot + interval
            return slot - now

    def acquire(self, key: tuple, requests_per_second: float) -> float:
        wait = self.reserve(key, requests_per_second)
        if wait > 0:
            time.sleep(wait)
        return wait

    async def acquire_async(self, key: tuple, requests_per_second: float) -> float:
        wait = self.reserve(key, requests_per_second)
        if wait > 0:
            await asyncio.sleep(wait)
        return wait
