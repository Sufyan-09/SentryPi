"""Consent to monitor this network (report 6.17, FR-29, OBS-16D-01).

One answer for the whole appliance, given and withdrawn by a signed-in user, who confirms it
for everybody the report names. It is not the right to use the console, not the display mode
of a session, and not the confirmation that a single port scan asks for.

Every answer is kept, here and in the hash-chained activity log: who (the user name), when, and
which wording. An answer to an earlier wording is kept too, but does not count for this one.

Consent counts only while the database and a permit file next to it agree (``permits.py``), so
that a withdrawal needs only one of them to work and no older database brings an answer back.

What it does not cover: scanning a device (``vulnscan/permission.py``) and blocking one
(``remediation``) have permissions of their own.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.services.onboarding.permits import Permits
from sentrypi.storage.repos import RemediationRepo, SettingsRepo

log = logging.getLogger(__name__)

KEY = "onboarding"
#: Raised with every change of what is agreed to; earlier answers must then be asked again.
CONSENT_VERSION = 3
CONSENT_TEXT = (
    "I confirm I own this network or have explicit consent from all network owners, co-owners, "
    "or co-users to monitor traffic on it."
)
#: What is agreed to. Both lists describe the same rules, in the words of each dashboard.
CONSENT_DETAILS = (
    "What it does: SentryPi listens to the traffic that passes it. It notes which devices are there, when "
    "they are active, how much they send, and which addresses and website names they contact.",
    "What it keeps: device names and addresses, traffic amounts, contacted addresses and names, and "
    "alerts. They stay on this SentryPi. When it looks up a suspicious internet address or a known "
    "software problem, it sends only that address, or the program's name and version.",
    "What it cannot see: most traffic is encrypted. SentryPi then sees who talks to whom and how much, "
    "but not what is said. Traffic that does not pass it stays invisible.",
    "Detection programs next to it, such as Suricata, listen for themselves and can keep parts of the "
    "traffic in their own logs. Installed the standard way, they run only while this consent counts. "
    "Otherwise they go on until somebody stops them, and SentryPi tells you when it sees that.",
    "What it does not allow: checking a device for weaknesses and blocking a device. Each asks for its own "
    "permission.",
    "You can withdraw this at any time under System. Listening stops at once, and it does not start again "
    "by itself. Permissions to check devices end too. What was recorded before stays until the usual "
    "clean-up, and devices that are blocked stay blocked.",
    "SentryPi records the answer of whoever is signed in. It cannot check whether everybody in the home "
    "agreed. In a rented home that includes the landlord, for hardware on the network.",
)
CONSENT_DETAILS_PRO = (
    "Passive monitoring: packet capture on the monitored interface, analysed in memory. It reads Ethernet, ARP, "
    "IPv4, TCP, UDP, DNS and mDNS/SSDP headers and names, and the logs of Suricata, Snort, Zeek and the DNS filter "
    "where they are switched on.",
    "Stored in the local database: MAC and IP addresses, names, vendors, services, traffic counters, network "
    "events, alerts with their evidence, and the activity log. Outgoing look-ups hold a public IP address (threat "
    "intelligence, if keys are set) or a product with its version (NVD), never an internal address.",
    "Encrypted traffic is not decrypted. Endpoints, sizes, timing, DNS names and the server name of a TLS "
    "connection can be visible, its content is not. IPv6 is counted, not analysed.",
    "Suricata, Snort and Zeek capture in processes of their own and may log payload excerpts, depending on "
    "their configuration. With the consent guard their units run only while this consent counts. Without it "
    "they go on, and SentryPi names those whose process it sees on this machine.",
    "Not covered: active assessment (vulnerability scan, port scan) needs a permission for each device, and "
    "network enforcement (block, rate limit) a confirmed request for each action.",
    "Withdrawal, under System: capture and log ingestion stop first, then the answer is stored. A restart or an "
    "older database does not bring it back. Scan permissions end with it and running scans are cancelled. "
    "Records stay until retention removes them; active blocks stay.",
    "The answer is that of the signed-in account, for everybody concerned. There are no accounts for co-owners "
    "and co-users, so their agreement is stated, not verified. This is a technical safeguard, not a legal opinion.",
)
MONITORING = "monitoring"  # the name of its permit
_FIELDS = ("consent", "consent_at", "consent_by", "consent_version", "consent_withdrawn_at", "consent_history",
           "consent_grant")


class ConsentLog:
    def __init__(self, settings: SettingsRepo, audit: RemediationRepo, permits: Permits) -> None:
        self.settings = settings
        self.audit = audit
        self.permits = permits

    def setup(self) -> dict[str, Any]:
        """What the setup stored, of which the consent is a part. Damaged means empty."""
        state = self.settings.get(KEY, {})
        return state if isinstance(state, dict) else {}

    @staticmethod
    def _recorded(state: dict[str, Any]) -> bool:
        return state.get("consent") is True and state.get("consent_version") == CONSENT_VERSION

    def _confirmed(self, state: dict[str, Any]) -> bool:
        grant = state.get("consent_grant")
        return isinstance(grant, str) and bool(grant) and self.permits.read(MONITORING) == grant

    def given(self) -> bool:
        """``STORE_ERRORS`` when it cannot be told."""
        state = self.setup()
        return self._recorded(state) and self._confirmed(state)

    def withdrawn(self) -> bool:
        """Somebody said no, which is more than nobody having said yes."""
        state = self.setup()
        if self._recorded(state):
            return not self._confirmed(state)
        return state.get("consent_withdrawn_at") is not None

    def describe(self) -> dict[str, Any]:
        state = self.setup()
        try:
            given = self.given()
        except OSError:
            given = False  # a permit that cannot be read is none; the status says what is wrong
        return {
            "consent": given,
            "consent_at": state.get("consent_at") if given else None,
            "consent_by": state.get("consent_by") if given else None,
            "consent_withdrawn_at": state.get("consent_withdrawn_at") if not given else None,
            # An answer to an earlier wording exists. It is not taken for an answer to this one.
            "consent_outdated": bool(state.get("consent")) and not self._recorded(state),
            "consent_history": self._history(state),
        }

    @staticmethod
    def _history(state: dict[str, Any]) -> list[dict[str, Any]]:
        history = list(state.get("consent_history") or [])
        if not history and state.get("consent"):  # recorded before answers were kept
            history.append({"answer": "given", "ts": state.get("consent_at"), "by": state.get("consent_by"),
                            "version": state.get("consent_version", 1)})
        return history

    def give(self, *, actor: str, now: float) -> bool:
        """Record consent. False when it was already given, which changes nothing.

        The permit is written last and inside the transaction: without it nothing is stored.
        """
        with self.settings.db.transaction():
            if self.given():
                return False
            state = self.setup()
            history = self._history(state)
            state.pop("consent_withdrawn_at", None)
            grant = new_id("mc-")
            state.update(consent=True, consent_at=now, consent_by=actor, consent_version=CONSENT_VERSION,
                         consent_grant=grant)
            self._write(state, history, "given", actor, now)
            self.permits.write(MONITORING, grant)
        return True

    def withdraw(self, *, actor: str, now: float, answer: str = "withdrawn") -> bool:
        """Record a withdrawal. False when there was no consent to withdraw."""
        with self.settings.db.transaction():
            state = self.setup()
            if not state.get("consent"):
                return False
            history = self._history(state)
            state.pop("consent_grant", None)
            state.update(consent=False, consent_withdrawn_at=now)
            self._write(state, history, answer, actor, now)
        return True

    def drop_permit(self) -> None:
        """The half of a withdrawal that does not need the database. ``OSError`` when it failed."""
        self.permits.remove(MONITORING)

    def settle(self, *, now: float) -> bool:
        """Write down that a recorded consent does not count, because its permit is gone.

        That is how a withdrawal looks that the database never got, and a database that was put
        back from an earlier day. True when there was such an answer.
        """
        state = self.setup()
        if not self._recorded(state) or self._confirmed(state):
            return False
        return self.withdraw(actor="system", now=now, answer="not_confirmed")

    def renew_permit(self) -> None:
        """Write the permit again. ``OSError`` when a withdrawal could not be stored there either."""
        grant = self.setup().get("consent_grant")
        if grant:
            self.permits.write(MONITORING, grant)

    def _write(self, state: dict[str, Any], history: list[dict[str, Any]], answer: str, actor: str, now: float) -> None:
        history.append({"answer": answer, "ts": now, "by": actor, "version": CONSENT_VERSION})
        state["consent_history"] = history
        self.settings.set(KEY, state)
        self.audit.append(
            action_id=new_id("consent-"), action="monitoring_consent", target="network", actor=actor,
            status=answer, params={"version": CONSENT_VERSION}, ts=now,
        )

    # -- a restored backup must not bring an old answer back ---------------------------------
    def snapshot(self) -> dict[str, Any]:
        state = self.setup()
        return {name: state[name] for name in _FIELDS if name in state}

    def reinstate(self, snapshot: dict[str, Any]) -> None:
        state = {name: value for name, value in self.setup().items() if name not in _FIELDS}
        self.settings.set(KEY, {**state, **snapshot})


class ConsentNotice:
    """A small file that says whether there is consent now, for programs outside SentryPi.

    Suricata, Snort and Zeek capture by themselves. ``deploy/engines/consent_guard.py`` reads
    this file and lets an engine run only while it says yes. It holds the answer and nothing
    about people. No file, or one that cannot be read, means no.

    While it says yes, the time of change of a second, empty file is renewed every minute, so that a
    reader can tell a SentryPi that is watching from one that is gone. The notice itself is only
    touched when the answer changes: engine-consent.path starts an engine then, and it must not
    start one that an administrator stopped.
    """

    RENEW_S = 60.0

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.alive = self.path.with_name(self.path.name + ".alive")
        self._said: bool | None = None
        self._renewed = 0.0
        self.problem = ""

    def write(self, *, given: bool, now: float) -> bool:
        """Say it, if it is not what the file says already. False when that did not work."""
        if self._said is given and self.path.is_file() and (not given or self._still()):
            return True
        fresh = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if given:
                self._sign()
            fresh.write_text(json.dumps({"consent": given, "consent_version": CONSENT_VERSION, "since": now}),
                             encoding="utf-8")
            fresh.chmod(0o644)
            os.replace(fresh, self.path)
        except OSError as exc:
            self._said = None  # tried again in the next round
            if not given:
                with contextlib.suppress(OSError):
                    self.path.unlink()  # it must not go on saying yes
            if str(exc) != self.problem:
                log.error("cannot tell the detection engines about consent in %s: %s", self.path, exc)
            self.problem = str(exc)
            return False
        self._said, self.problem, self._renewed = given, "", time.monotonic()
        return True

    def _sign(self) -> None:
        self.alive.touch()
        self.alive.chmod(0o644)

    def _still(self) -> bool:
        if time.monotonic() - self._renewed >= self.RENEW_S:
            try:
                self._sign()
            except OSError:
                return False  # written again as a whole
            self._renewed = time.monotonic()
        return True
