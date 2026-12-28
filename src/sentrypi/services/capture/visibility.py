"""How much of the network reaches the capture interface (M04), judged from what arrives.

An open capture socket says nothing about this. On an ordinary switch port, or a virtual
network that keeps traffic between two machines to themselves, SentryPi hears every
broadcast and none of the conversations, and looks perfectly healthy while doing so.

The evidence is *third-party unicast*: a frame from one machine to another, neither of them
this appliance. Hearing some proves that at least part of other devices' traffic arrives.
Hearing none while other devices are clearly broadcasting is the sign of a limited position.
Hearing nothing at all proves nothing, because the network may simply be quiet.

This only counts frames that arrive. It never sends any, and it cannot say how much it does
not receive: no passive method can. So no state here means "everything is visible".
"""

from __future__ import annotations

import threading
from collections import Counter, deque
from collections.abc import Set as AbstractSet
from typing import Any

BUCKET_S = 60.0
#: What the verdict looks back on. Long, so that a quiet hour is not called a fault.
WINDOW_S = 3600.0
#: No warning before this much listening: devices broadcast when they join, then talk.
SETTLE_S = 600.0
#: Third-party unicast needed to call it visible. A switch also floods the odd frame whose
#: destination it has not learned yet, so a handful, or a small share, is no proof.
MIN_THIRD_PARTY = 10
MIN_SHARE = 0.05
#: Broadcast and multicast from others needed before missing unicast means anything, and how
#: much of it from devices other than the noisiest: one that nobody answers is normal.
MIN_GROUP = 30
MIN_GROUP_REST = 10
#: Senders told apart per minute.
MAX_SENDERS = 256

BROADCAST = "FF:FF:FF:FF:FF:FF"
FIELDS = ("broadcast", "multicast", "unicast_appliance", "unicast_third_party")

_TEXT = {
    "third_party_visible": (
        "Other devices' conversations are being received",
        "SentryPi receives traffic between other devices. It cannot tell whether that is all of it: "
        "traffic that never reaches this interface cannot be counted.",
    ),
    "limited": (
        "SentryPi may be hearing only part of this network",
        "Other devices are broadcasting, but almost none of the traffic between them arrives here. "
        "Most of what they do would go unseen. On a switch, use a mirror port; on a virtual "
        "network, check the promiscuous mode setting of this machine's network adapter.",
    ),
    "starting": (
        "Still finding out what can be heard",
        "SentryPi has not listened long enough to say whether it receives other devices' traffic.",
    ),
    "quiet": (
        "Too little traffic to tell",
        "Not enough has been received in the last hour to say whether other devices' traffic "
        "arrives here. A quiet network looks the same.",
    ),
    "own_address_unknown": (
        "Not known",
        "SentryPi could not read its own network addresses, so it cannot tell its own traffic "
        "from that of other devices.",
    ),
    "unavailable": ("Not listening", "Packet capture is not running, so nothing is received."),
    "simulated": ("Simulated traffic", "This is a scripted demonstration, not a network."),
}


class Visibility:
    """Written by the tick thread, read by the API. Memory is bounded: one bucket a minute."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._totals: Counter[str] = Counter()
        #: (start, frames by kind, broadcast and multicast frames by sender).
        self._buckets: deque[tuple[float, Counter[str], Counter[str]]] = deque()
        self._since: float | None = None

    def observe(
        self, src_mac: str, dst_mac: str, frames: int, ts: float, own_macs: AbstractSet[str]
    ) -> None:
        if not src_mac or not dst_mac:
            return
        own = src_mac in own_macs
        if dst_mac == BROADCAST:
            kind = "broadcast"
        elif int(dst_mac[:2], 16) & 1:
            kind = "multicast"
        else:
            kind = "unicast_appliance" if own or dst_mac in own_macs else "unicast_third_party"
        with self._lock:
            self._totals[kind] += frames
            start = ts - ts % BUCKET_S
            if not self._buckets or self._buckets[-1][0] < start:
                self._buckets.append((start, Counter(), Counter()))
                while self._buckets[0][0] < start - WINDOW_S:
                    self._buckets.popleft()
            _start, bucket, senders = self._buckets[-1]
            bucket[kind] += frames
            if kind in ("broadcast", "multicast") and not own:
                bucket["group_from_others"] += frames
                if src_mac in senders or len(senders) < MAX_SENDERS:
                    senders[src_mac] += frames

    def restart(self, now: float) -> None:
        """Judge afresh from ``now``: the interface was down, or the clock was set. Totals stay."""
        with self._lock:
            self._since = now
            self._buckets.clear()

    def report(
        self, now: float, *, capturing: bool = True, simulated: bool = False, own_known: bool = True
    ) -> dict[str, Any]:
        with self._lock:
            if self._since is None:
                self._since = now
            since = self._since
            window: Counter[str] = Counter()
            senders: Counter[str] = Counter()
            for start, bucket, bucket_senders in self._buckets:
                if start >= now - WINDOW_S:
                    window.update(bucket)
                    senders.update(bucket_senders)
            totals = {name: self._totals[name] for name in FIELDS}
        heard, group = window["unicast_third_party"], window["group_from_others"]
        state, reason = "undetermined", "quiet"
        if simulated:
            state = reason = "simulated"
        elif not capturing:
            state = reason = "unavailable"
        elif not own_known:
            reason = "own_address_unknown"
        elif heard >= MIN_THIRD_PARTY and heard >= MIN_SHARE * group:
            state = reason = "third_party_visible"
        elif now - since < SETTLE_S:
            reason = "starting"
        elif group >= MIN_GROUP and group - max(senders.values(), default=0) >= MIN_GROUP_REST:
            state = reason = "limited"
        title, detail = _TEXT[reason]
        return {
            "state": state, "reason": reason, "title": title, "detail": detail,
            "since": since, "window_s": WINDOW_S,
            "window": {**{name: window[name] for name in FIELDS},
                       "group_from_others": group, "other_senders": len(senders)},
            "totals": totals,
        }
