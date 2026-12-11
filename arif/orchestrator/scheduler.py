"""Async rate limiting, retries with jitter, and circuit breaking."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from random import Random
from typing import TypeVar

T = TypeVar("T")


class CircuitOpenError(RuntimeError):
    """Raised when a target is temporarily isolated after repeated failures."""


class TokenBucket:
    """Deterministic-latency token bucket for outbound HTTP requests."""

    def __init__(self, rate_per_second: float, capacity: float | None = None) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive")
        self.rate = rate_per_second
        self.capacity = capacity if capacity is not None else max(1.0, rate_per_second)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            wait_for = 0.0
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self.updated
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.updated = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait_for = (1.0 - self.tokens) / self.rate
            await asyncio.sleep(max(0.001, wait_for))


class CircuitBreaker:
    """Simple failure-count breaker with a cooldown window."""

    def __init__(self, failure_threshold: int = 5, cooldown_s: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_s = cooldown_s
        self.failures = 0
        self.opened_at: float | None = None

    def _maybe_half_open(self) -> None:
        if self.opened_at is not None and time.monotonic() - self.opened_at >= self.cooldown_s:
            self.opened_at = None
            self.failures = max(0, self.failure_threshold - 1)

    def allow(self) -> None:
        self._maybe_half_open()
        if self.opened_at is not None:
            raise CircuitOpenError("target circuit breaker is open")

    def record_success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def record_failure(self) -> None:
        self.failures += 1
        if self.failures >= self.failure_threshold:
            self.opened_at = time.monotonic()

    @property
    def is_open(self) -> bool:
        self._maybe_half_open()
        return self.opened_at is not None


async def retry_with_jitter(
    operation: Callable[[], Awaitable[T]],
    *,
    attempts: int = 3,
    base_delay_s: float = 0.05,
    rng: Random | None = None,
) -> T:
    """Retry transient failures with full jitter. Re-raises the final error."""

    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    generator = rng or Random(0)
    last_error: Exception | None = None
    for attempt in range(attempts):
        try:
            return await operation()
        except CircuitOpenError:
            raise
        except Exception as exc:
            last_error = exc
            if attempt == attempts - 1:
                break
            ceiling = base_delay_s * (2**attempt)
            await asyncio.sleep(generator.uniform(0.0, ceiling))
    if last_error is None:
        raise RuntimeError("retry operation failed without an exception")
    raise last_error


class ShutdownController:
    """Cooperative graceful shutdown shared by campaigns."""

    def __init__(self) -> None:
        self.event = asyncio.Event()

    def request(self) -> None:
        self.event.set()

    @property
    def requested(self) -> bool:
        return self.event.is_set()
