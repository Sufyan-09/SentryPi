"""Regression tests for namespace-scoped lab nftables operations."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.lab import LocalNetnsRunner


def _runner(monkeypatch: pytest.MonkeyPatch) -> tuple[LocalNetnsRunner, list[list[str]], list[dict]]:
    calls: list[list[str]] = []
    kwargs_seen: list[dict] = []

    monkeypatch.setattr("sentrypi.hal.lab.shutil.which", lambda _binary: "/usr/sbin/fake")
    
    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        kwargs_seen.append(kwargs)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("sentrypi.hal.lab.subprocess.run", fake_run)
    return LocalNetnsRunner(namespace="sentry-test"), calls, kwargs_seen


def test_nft_set_mutations_execute_inside_the_configured_namespace(monkeypatch):
    runner, calls, _ = _runner(monkeypatch)

    runner._v_nft_block_ip("192.168.50.8")
    runner._v_nft_unblock_mac("AA:BB:CC:DD:EE:FF")
    runner._v_nft_rate_limit("192.168.50.9", 256)
    runner._v_nft_unrate_limit("192.168.50.9")

    assert calls == [
        ["ip", "netns", "exec", "sentry-test", "nft", "add", "element",
         "inet", "sentrypi_fw", "blocked_ips", "{", "192.168.50.8", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "delete", "element",
         "bridge", "sentrypi_pre", "blocked_macs", "{", "AA:BB:CC:DD:EE:FF", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "add", "element",
         "inet", "sentrypi_fw", "rate_limited_ips", "{", "192.168.50.9", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "delete", "element",
         "inet", "sentrypi_fw", "rate_limited_ips", "{", "192.168.50.9", "}"],
    ]


def test_ruleset_is_checked_before_it_is_applied(monkeypatch):
    runner, calls, kwargs_seen = _runner(monkeypatch)

    result = runner._v_nft_apply("table inet sample {}")

    assert result == {"applied": True}
    assert [call[5:7] for call in calls] == [["-c", "-f"], ["-f", "-"]]
    assert all(call[:5] == ["ip", "netns", "exec", "sentry-test", "nft"] for call in calls)
    assert all(kwargs.get("input") == "table inet sample {}" for kwargs in kwargs_seen)


def test_lab_dns_block_refuses_to_write_to_the_host(monkeypatch):
    runner = LocalNetnsRunner(namespace="sentry-test")

    def forbidden_run(*_args, **_kwargs):
        raise AssertionError("DNS lab operation must not invoke host commands")

    monkeypatch.setattr("sentrypi.hal.lab.subprocess.run", forbidden_run)

    with pytest.raises(HalUnavailable, match="refusing to modify the host"):
        runner._v_dns_block("example.test")
