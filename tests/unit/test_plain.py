"""Home mode's wording: no codes and no addresses, and nothing else taken away."""

from __future__ import annotations

import pytest

from sentrypi.api.plain import home_status, plain_name, plain_text


@pytest.mark.parametrize(("text", "plain"), [
    ("Camera contacted 203.0.113.9:4444", "Camera contacted an address"),
    ("Camera (192.168.1.5) went silent", "Camera went silent"),
    ("Scan of 10.0.0.0/24 seen", "Scan of an address seen"),
    ("Reached 2001:db8::1 today", "Reached an address today"),
    ("From fe80:0:0:0:1:2:3:4 (fe80::1), or ::1", "From an address, or an address"),
    ("SR-04 fired for T1571.001 and CVE-2024-12345", "a known issue fired for a known issue and a known issue"),
    ("One\nTechnical detail: rule SR-04, ip=1.2.3.4\nTwo", "One\nTwo"),
    ("Espressif AA:BB:CC:00:11:22 joined", "Espressif device 11:22 joined"),
    # what looks similar and is not technical detail
    ("Firmware 1.2.3 at 12:30:45, 99.5 % of 1,000", "Firmware 1.2.3 at 12:30:45, 99.5 % of 1,000"),
    ("The TV used 5 GB in 24 hours (twice its usual)", "The TV used 5 GB in 24 hours (twice its usual)"),
])
def test_plain_text(text, plain):
    assert plain_text(text) == plain


def test_unnamed_devices_stay_distinguishable():
    assert plain_name("Acme AA:BB:CC:00:00:01") != plain_name("Acme AA:BB:CC:00:00:02")
    assert plain_name("Door camera") == "Door camera"


def test_status_lists_become_counts_and_the_original_is_untouched():
    full = {"rules": {"inert": ["SR-06", "SR-07"], "active": 3}, "bridge": {"state": "up", "rules": [{"kind": "mac", "value": "x"}]}}
    out = home_status(full)
    assert out == {"rules": {"inert": 2, "active": 3}, "bridge": {"state": "up", "rules": 1}}
    assert full["rules"]["inert"] == ["SR-06", "SR-07"]
