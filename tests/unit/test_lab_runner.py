"""Regression tests for namespace-scoped lab nftables operations."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from sentrypi.hal.errors import HalError, HalUnavailable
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
         "bridge", "sentrypi_pre", "blocked_ips", "{", "192.168.50.8", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "delete", "element",
         "bridge", "sentrypi_pre", "blocked_macs", "{", "AA:BB:CC:DD:EE:FF", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "add", "element",
         "bridge", "sentrypi_pre", "rate_limited_ips", "{", "192.168.50.9", "}"],
        ["ip", "netns", "exec", "sentry-test", "nft", "delete", "element",
         "bridge", "sentrypi_pre", "rate_limited_ips", "{", "192.168.50.9", "}"],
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


def test_missing_bridge_is_reported_as_absent(monkeypatch):
    runner = LocalNetnsRunner(namespace="sentry-test")
    monkeypatch.setattr(
        runner,
        "_run",
        lambda _argv: "1: lo: <LOOPBACK> mtu 65536\n2: eth0: <UP> mtu 1500\n",
    )

    assert runner._v_bridge_state("br0") == {
        "exists": False,
        "members": [],
        "has_ip": False,
        "detail": "no such link",
    }


def test_bridge_state_normalizes_veth_names_and_detects_ip(monkeypatch):
    runner = LocalNetnsRunner(namespace="sentry-test")
    responses = iter([
        "1: lo: <LOOPBACK> mtu 65536\n2: br0: <UP> mtu 1500\n",
        "3: eth0@if4: <UP> mtu 1500\n4: eth1@if5: <UP> mtu 1500\n",
        "2: br0: <UP> mtu 1500 qdisc noqueue state UP group default\n    inet 192.0.2.2/24 scope global br0\n",
    ])
    monkeypatch.setattr(runner, "_run", lambda _argv: next(responses))

    state = runner._v_bridge_state("br0")

    assert state["exists"] is True
    assert state["members"] == ["eth0", "eth1"]
    assert state["has_ip"] is True


def test_invalid_ruleset_is_not_applied_after_check_failure(monkeypatch):
    runner, calls, _kwargs_seen = _runner(monkeypatch)
    calls_seen = 0

    def reject_check(argv, **kwargs):
        nonlocal calls_seen
        calls_seen += 1
        calls.append(list(argv))
        if "-c" in argv:
            return SimpleNamespace(returncode=1, stdout="", stderr="syntax error")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("sentrypi.hal.lab.subprocess.run", reject_check)

    with pytest.raises(HalError, match="lab nft command failed"):
        runner._v_nft_apply("table inet broken {}")
    assert calls_seen == 1
    assert len(calls) == 1
