"""M11 — the two cache backends must behave the same.

``build_cache`` may hand the appliance either Redis or the in-process store, and
nothing above it is allowed to care which. The tests therefore run the same contract
against both: a fake Redis client exercises the *shipped* ``RedisCache`` code (not a
stub), while ``MemoryCache`` runs directly.

Regression: ``MemoryCache.zadd(ttl_s=...)`` recorded the deadline but never checked
it, so an expired sorted set lived forever — a rate window that Redis would forget
kept accumulating on the fallback backend.
"""

from __future__ import annotations

import time

import pytest

from sentrypi.storage.cache import MemoryCache, RedisCache, build_cache


def make_backend(name: str):
    if name == "memory":
        return MemoryCache()
    fakeredis = pytest.importorskip("fakeredis")
    # Skip ``__init__`` (which pings a real server) but keep the real methods.
    cache = object.__new__(RedisCache)
    cache._client = fakeredis.FakeStrictRedis(decode_responses=True)
    return cache


@pytest.fixture(params=["memory", "redis"])
def cache(request):
    backend = make_backend(request.param)
    yield backend
    backend.flush()


class TestBackendContract:
    def test_values_round_trip(self, cache):
        assert cache.get("missing") is None
        cache.set("hello", {"nested": [1, 2, 3]})
        assert cache.get("hello") == {"nested": [1, 2, 3]}
        assert "hello" in cache.keys("*")
        assert [k for k in cache.keys("hel*")] == ["hello"]

        cache.delete("hello")
        assert cache.get("hello") is None

    def test_incr_starts_from_zero_and_accumulates(self, cache):
        assert cache.incr("counter", 2) == 2
        assert cache.incr("counter", 0.5) == 2.5
        assert cache.incr("counter", -0.5) == 2.0

    def test_queue_is_fifo(self, cache):
        for value in ("first", "second", "third"):
            cache.lpush("jobs", value)
        assert cache.llen("jobs") == 3
        assert [cache.pop_latest("jobs") for _ in range(3)] == ["first", "second", "third"]
        assert cache.pop_latest("jobs") is None

    def test_sorted_set_window(self, cache):
        for member, score in (("early", 1.0), ("mid", 5.0), ("late", 9.0)):
            cache.zadd("window", score, member)
        assert cache.zrange_by_score("window", 0, 6) == ["early", "mid"]
        assert cache.zremrange_by_score("window", 0, 6) == 2
        assert cache.zrange_by_score("window", 0, 100) == ["late"]

    def test_sorted_set_ttl_expires(self, cache):
        cache.zadd("window", 1.0, "member", ttl_s=1)
        assert cache.zrange_by_score("window", 0, 10) == ["member"]
        time.sleep(1.05)
        assert cache.zrange_by_score("window", 0, 10) == [], "expired window survived"
        assert "window" not in cache.keys("*")

    def test_flush_empties_every_container(self, cache):
        cache.set("a", 1)
        cache.zadd("b", 1, "m")
        cache.lpush("c", 1)
        assert set(cache.keys()) == {"a", "b", "c"}
        cache.flush()
        assert cache.keys() == []


class TestMemoryBackendDetails:
    def test_keys_deduplicates_a_sorted_set_and_its_deadline(self):
        cache = MemoryCache()
        cache.zadd("window", 1.0, "member", ttl_s=60)
        # The deadline lives in ``_data`` as a placeholder; ``keys()`` must not report
        # the same key twice because of it.
        assert cache.keys() == ["window"]

    def test_set_ttl_expires_the_value(self):
        cache = MemoryCache()
        cache.set("short", "value", ttl_s=0)
        assert cache.get("short") is None
        assert cache.keys() == []


class TestBackendSelection:
    def test_memory_is_always_available(self):
        cache = build_cache("memory")
        assert cache.backend_name() == "memory"

    def test_an_unknown_backend_is_a_configuration_error(self):
        with pytest.raises(ValueError, match="unknown cache backend"):
            build_cache("sqlite")

    def test_auto_degrades_when_redis_is_unreachable(self, monkeypatch):
        from sentrypi.storage import cache as module

        class Unreachable:
            def __init__(self, url: str = "") -> None:
                raise ConnectionError("connection refused")

        monkeypatch.setattr(module, "RedisCache", Unreachable)
        cache = build_cache("auto")
        assert cache.backend_name() == "memory"

    def test_explicit_redis_fails_loudly_instead_of_degrading(self, monkeypatch):
        from sentrypi.storage import cache as module

        class Unreachable:
            def __init__(self, url: str = "") -> None:
                raise ConnectionError("connection refused")

        monkeypatch.setattr(module, "RedisCache", Unreachable)
        with pytest.raises(ConnectionError):
            build_cache("redis")
