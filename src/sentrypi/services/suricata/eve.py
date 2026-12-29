"""What an EVE alert record must contain before SentryPi makes an alert of it.

Suricata writes every alert with the same function (``AlertJsonHeader`` in
``output-json-alert.c``, 7.0 and 8.0), so ``alert.signature_id`` is always there: it says
which signature matched. ``src_ip``, ``dest_ip`` and ``proto`` are there for every IP packet.
In one real case all three are empty (7.0) or missing (8.0): a signature that matches a packet
which is not IP or is too damaged to have addresses.

A record without these did not come whole from Suricata. Filling the gaps with defaults made
an alert that names no signature and no device, which looks like a finding and cannot be
investigated. Such a record is refused; the original line stays in ``eve.json``.
"""

from __future__ import annotations

import ipaddress
from typing import Any


class MalformedEveAlert(ValueError):
    """The record does not identify what matched, or whose traffic it was."""


def check_alert(record: dict[str, Any]) -> dict[str, Any]:
    """The record's ``alert`` object with whole-number ids. Raises ``MalformedEveAlert``.

    ``signature`` may be empty, as it is for a rule without a ``msg``. A missing ``gid`` is 1
    and a missing ``severity`` 3, Suricata's own defaults.
    """
    alert = record.get("alert")
    if not isinstance(alert, dict):
        raise MalformedEveAlert("it has no alert object")
    signature_id = _whole_number(alert, "signature_id")
    if signature_id is None or signature_id < 1:
        raise MalformedEveAlert("it has no signature_id")
    for name in ("signature", "category"):
        if not isinstance(alert.get(name) or "", str):
            raise MalformedEveAlert(f"its {name} is not text")
    gid, severity = _whole_number(alert, "gid"), _whole_number(alert, "severity")
    _check_addresses(record)
    return {
        **alert,
        "signature_id": signature_id,
        "gid": 1 if gid is None else gid,
        "severity": 3 if severity is None else severity,
        "signature": alert.get("signature") or "",
        "category": alert.get("category") or "",
    }


def _whole_number(alert: dict[str, Any], name: str) -> int | None:
    value = alert.get(name)
    if value is None:
        return None
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) < 20:
        return int(value)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MalformedEveAlert(f"its {name} is not a whole number")
    return value


def _check_addresses(record: dict[str, Any]) -> None:
    names = ("src_ip", "dest_ip")
    if all(record.get(name) in (None, "") for name in (*names, "proto")):
        return  # not an IP packet
    for name in names:
        value = record.get(name)
        if value in (None, ""):
            raise MalformedEveAlert(f"it has no {name}")
        try:
            if not isinstance(value, str):
                raise ValueError(value)
            ipaddress.ip_address(value)
        except ValueError:
            raise MalformedEveAlert(f"its {name} is not an address") from None
