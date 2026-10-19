"""M11 — cache abstraction.

The blueprint specifies Redis 7 for metrics, the CVE cache and the LLM queue. That
is the right choice *on the Pi*, but it makes the laptop dev path depend on a
service, and ``fakeredis`` in tests means the tested code is not the shipped code.

So: one small interface, two backends, chosen at runtime. ``auto`` tries Redis and
degrades to the in-process backend with a loud log line rather than refusing to
boot. The CVE cache is the only place where losing cache state across a restart
actually costs something, and it re-fetches on demand.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Protocol

log = logging.getLogger(__name__)

DEFAULT_TTL_S = 60


class CacheStore(Protocol):
    def get(self, key: str) -> Any | None: ...

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None: ...

    def delete(self, key: str) -> None: ...

    def incr(self, key: str, amount: float = 1.0, ttl_s: int | None = None) -> float: ...

    def zadd(self, key: str, score: float, member: str, ttl_s: int | None = None) -> None: ...

    def zrange_by_score(self, key: str, min_score: float, max_score: float) -> list[str]: ...

    def zremrange_by_score(self, key: str, min_score: float, max_score: float) -> int: ...

    def pop_latest(self, key: str) -> Any | None: ...

    def lpush(self, key: str, value: Any) -> None: ...

    def llen(self, key: str) -> int: ...

    def keys(self, pattern: str = "*") -> list[str]: ...

    def flush(self) -> None: ...

    def backend_name(self) -> str: ...


class MemoryCache:
    """In-process cache. Same semantics as the Redis backend, no service needed."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[Any, float | None]] = {}
        self._zsets: dict[str, dict[str, float]] = {}
        self._lists: dict[str, list[Any]] = {}
        self._lock = threading.RLock()

    def _expired(self, key: str, now: float) -> bool:
        entry = self._data.get(key)
        if entry is None:
            return False
        _, expiry = entry
        return expiry is not None and expiry <= now

    def _sweep(self, now: float) -> None:
        # Redis expires the whole key, whatever its type. ``zadd(ttl_s=...)`` keeps the
        # deadline in ``_data``, so dropping only that dict left the sorted set alive
        # forever and made the two backends disagree about an expired rate window.
        for key in [k for k in self._data if self._expired(k, now)]:
            self._data.pop(key, None)
            self._zsets.pop(key, None)
            self._lists.pop(key, None)

    def get(self, key: str) -> Any | None:
        with self._lock:
            now = time.time()
            self._sweep(now)
            entry = self._data.get(key)
            return None if entry is None else entry[0]

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:
        with self._lock:
            expiry = None if ttl_s is None else time.time() + ttl_s
            self._data[key] = (value, expiry)

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)
            self._zsets.pop(key, None)
            self._lists.pop(key, None)

    def incr(self, key: str, amount: float = 1.0, ttl_s: int | None = None) -> float:
        with self._lock:
            current = self.get(key) or 0
            total = float(current) + float(amount)
            entry = self._data.get(key)
            expiry = entry[1] if entry and entry[1] is not None else None
            if entry is None and ttl_s is not None:
                expiry = time.time() + ttl_s
            self._data[key] = (total, expiry)
            return total

    def zadd(self, key: str, score: float, member: str, ttl_s: int | None = None) -> None:
        with self._lock:
            self._zsets.setdefault(key, {})[member] = float(score)
            if ttl_s is not None:
                self._data.setdefault(key, (None, None))
                self._data[key] = (None, time.time() + ttl_s)

    def zrange_by_score(self, key: str, min_score: float, max_score: float) -> list[str]:
        with self._lock:
            self._sweep(time.time())
            items = self._zsets.get(key, {})
            return [m for m, s in sorted(items.items(), key=lambda kv: kv[1]) if min_score <= s <= max_score]

    def zremrange_by_score(self, key: str, min_score: float, max_score: float) -> int:
        with self._lock:
            self._sweep(time.time())
            items = self._zsets.get(key, {})
            doomed = [m for m, s in items.items() if min_score <= s <= max_score]
            for m in doomed:
                del items[m]
            return len(doomed)

    def lpush(self, key: str, value: Any) -> None:
        with self._lock:
            self._lists.setdefault(key, []).insert(0, value)

    def pop_latest(self, key: str) -> Any | None:
        """FIFO on the list, LIFO on the zset — one queue primitive for both."""
        with self._lock:
            bucket = self._lists.get(key)
            if bucket:
                return bucket.pop()
            return None

    def llen(self, key: str) -> int:
        with self._lock:
            return len(self._lists.get(key, []))

    def keys(self, pattern: str = "*") -> list[str]:
        with self._lock:
            self._sweep(time.time())
            prefix = pattern.rstrip("*")
            # A key may exist in more than one container (a sorted set keeps its
            # deadline in ``_data``), so deduplicate like Redis does.
            found = dict.fromkeys(
                list(self._data) + list(self._zsets) + list(self._lists)
            )
            return [k for k in found if k.startswith(prefix)]

    def flush(self) -> None:
        with self._lock:
            self._data.clear()
            self._zsets.clear()
            self._lists.clear()

    def backend_name(self) -> str:
        return "memory"


class RedisCache:
    """Redis-backed cache. Values are JSON-encoded so types survive the round trip."""

    def __init__(self, url: str = "redis://localhost:6379/0") -> None:
        import redis  # noqa: PLC0415 - optional dependency

        self._client = redis.Redis.from_url(url, decode_responses=True)
        self._client.ping()

    @property
    def client(self) -> Any:
        return self._client

    def get(self, key: str) -> Any | None:
        raw: Any = self._client.get(key)
        return None if raw is None else json.loads(raw)

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:
        self._client.set(key, json.dumps(value), ex=ttl_s)

    def delete(self, key: str) -> None:
        self._client.delete(key)

    def incr(self, key: str, amount: float = 1.0, ttl_s: int | None = None) -> float:
        if amount == int(amount):
            total = self._client.incrbyfloat(key, int(amount))
        else:
            total = self._client.incrbyfloat(key, float(amount))
        if ttl_s is not None and self._client.ttl(key) < 0:
            self._client.expire(key, ttl_s)
        return float(total)

    def zadd(self, key: str, score: float, member: str, ttl_s: int | None = None) -> None:
        self._client.zadd(key, {member: float(score)})
        if ttl_s is not None and self._client.ttl(key) < 0:
            self._client.expire(key, ttl_s)

    def zrange_by_score(self, key: str, min_score: float, max_score: float) -> list[str]:
        members: Any = self._client.zrangebyscore(key, min_score, max_score)
        return [str(member) for member in members]

    def zremrange_by_score(self, key: str, min_score: float, max_score: float) -> int:
        return int(self._client.zremrangebyscore(key, min_score, max_score))

    def lpush(self, key: str, value: Any) -> None:
        self._client.lpush(key, json.dumps(value))

    def pop_latest(self, key: str) -> Any | None:
        raw: Any = self._client.rpop(key)
        return None if raw is None else json.loads(raw)

    def llen(self, key: str) -> int:
        return int(self._client.llen(key))

    def keys(self, pattern: str = "*") -> list[str]:
        return [str(key) for key in self._client.keys(pattern)]

    def flush(self) -> None:
        self._client.flushdb()

    def backend_name(self) -> str:
        return "redis"


def build_cache(backend: str = "auto", url: str = "redis://localhost:6379/0") -> CacheStore:
    """Select a cache backend. ``auto`` prefers Redis and degrades gracefully."""
    if backend == "memory":
        return MemoryCache()
    if backend == "redis":
        try:
            return RedisCache(url)
        except Exception as exc:  # noqa: BLE001
            log.error("Redis requested but unreachable (%s); refusing to boot as configured", exc)
            raise
    if backend == "auto":
        try:
            cache = RedisCache(url)
            log.info("cache backend: redis at %s", url)
            return cache
        except Exception as exc:  # noqa: BLE001
            log.warning(
                "cache backend: memory (Redis unavailable: %s). "
                "Metrics and the CVE cache are process-local until Redis is up.",
                exc,
            )
            return MemoryCache()
    raise ValueError(f"unknown cache backend: {backend!r}")
