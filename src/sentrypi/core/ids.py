"""Identifier helpers.

Two flavours on purpose:

* ``new_id`` for storage keys — random, collision-safe.
* ``stable_id`` for device identity — derived from the MAC so a device keeps its
  id across restarts, database rebuilds and pcap replays.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import uuid

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex[:16]
    return f"{prefix}{raw}" if prefix else raw


def stable_id(value: str, prefix: str = "dev-") -> str:
    return prefix + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def normalise_mac(mac: str) -> str:
    """Uppercase colon-separated, accepting ``-``/``.``/no-separator forms.

    Raises ``ValueError`` on anything that is not a 48-bit unicast-ish MAC, so
    every caller that reaches nftables has already been validated (SEC / T-API-03).
    """
    if not mac:
        raise ValueError("empty MAC")
    cleaned = mac.strip().lower().replace("-", ":").replace(".", ":")
    if MAC_RE.match(cleaned):
        return cleaned.upper()
    hexonly = re.sub(r"[^0-9a-f]", "", mac.lower())
    if len(hexonly) != 12:
        raise ValueError(f"not a MAC address: {mac!r}")
    pairs = ":".join(hexonly[i : i + 2] for i in range(0, 12, 2))
    return pairs.upper()


def normalise_ip(ip: str) -> str:
    """Validate IPv4 and return it canonicalised. Rejects anything else."""
    if not ip:
        raise ValueError("empty IP")
    if not IPV4_RE.match(ip.strip()):
        raise ValueError(f"not an IPv4 address: {ip!r}")
    parts = [int(p) for p in ip.strip().split(".")]
    if any(p > 255 for p in parts):
        raise ValueError(f"IPv4 octet out of range: {ip!r}")
    return ".".join(str(p) for p in parts)


def oui(mac: str) -> str:
    """First three octets, lowercase, no separators — the OUI database key."""
    return re.sub(r"[^0-9a-f]", "", mac.lower())[:6]


def topic_hash(serial: str, salt: str = "sentrypi") -> str:
    """Unguessable ntfy topic suffix (T-NT-04): raw serial never leaves the device."""
    return hashlib.sha256(f"{salt}:{serial}".encode()).hexdigest()[:16]


def redact(value: str | None, keep: int = 3) -> str:
    """Redact a secret for logs — keeps a short prefix so operators can correlate."""
    if not value:
        return ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * (len(value) - keep)


def new_token(nbytes: int = 24) -> str:
    return secrets.token_urlsafe(nbytes)
