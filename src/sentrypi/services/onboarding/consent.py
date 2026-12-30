"""Consent to monitor this network (report 6.17, FR-29, OBS-16D-01).

One answer for the whole appliance, given and withdrawn by a signed-in user, who confirms it
for everybody the report names. It is not the right to use the console, not the display mode
of a session, and not the confirmation that a single port scan asks for.

Every answer is kept, here and in the hash-chained activity log: who (the user name), when, and
which wording. An answer to an earlier wording is kept too, but does not count for this one.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.storage.repos import RemediationRepo, SettingsRepo

log = logging.getLogger(__name__)

KEY = "onboarding"
#: Raised with every change of what is agreed to; earlier answers must then be asked again.
CONSENT_VERSION = 2
CONSENT_TEXT = (
    "I confirm I own this network or have explicit consent from all network owners, co-owners, "
    "or co-users to monitor traffic on it."
)
CONSENT_DETAILS = (
    "If you rent this home, your landlord must have agreed to monitoring hardware on the network. "
    "If you own it with others, every co-owner must have agreed.",
    "SentryPi records addresses, names, traffic volumes and announced services of the devices on "
    "this network, on this appliance.",
    "You can withdraw this at any time under System. Monitoring and scans then stop. What was "
    "recorded until then stays until it is deleted by the usual clean-up.",
)
_FIELDS = ("consent", "consent_at", "consent_by", "consent_version", "consent_withdrawn_at", "consent_history")


class ConsentLog:
    def __init__(self, settings: SettingsRepo, audit: RemediationRepo) -> None:
        self.settings = settings
        self.audit = audit

    def _state(self) -> dict[str, Any]:
        state = self.settings.get(KEY, {})
        return state if isinstance(state, dict) else {}

    def given(self) -> bool:
        state = self._state()
        return state.get("consent") is True and state.get("consent_version") == CONSENT_VERSION

    def withdrawn(self) -> bool:
        """Somebody said no, which is more than nobody having said yes."""
        return not self.given() and self._state().get("consent_withdrawn_at") is not None

    def describe(self) -> dict[str, Any]:
        state, given = self._state(), self.given()
        return {
            "consent": given,
            "consent_at": state.get("consent_at") if given else None,
            "consent_by": state.get("consent_by") if given else None,
            "consent_withdrawn_at": state.get("consent_withdrawn_at") if not given else None,
            # An answer to an earlier wording exists. It is not taken for an answer to this one.
            "consent_outdated": bool(state.get("consent")) and not given,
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
        """Record consent. False when it was already given, which changes nothing."""
        with self.settings.db.transaction():
            if self.given():
                return False
            state = self._state()
            history = self._history(state)
            state.pop("consent_withdrawn_at", None)
            state.update(consent=True, consent_at=now, consent_by=actor, consent_version=CONSENT_VERSION)
            self._write(state, history, "given", actor, now)
        return True

    def withdraw(self, *, actor: str, now: float) -> bool:
        """Record a withdrawal. False when there was no consent to withdraw."""
        with self.settings.db.transaction():
            state = self._state()
            if not state.get("consent"):
                return False
            history = self._history(state)
            state.update(consent=False, consent_withdrawn_at=now)
            self._write(state, history, "withdrawn", actor, now)
        return True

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
        state = self._state()
        return {name: state[name] for name in _FIELDS if name in state}

    def reinstate(self, snapshot: dict[str, Any]) -> None:
        state = {name: value for name, value in self._state().items() if name not in _FIELDS}
        self.settings.set(KEY, {**state, **snapshot})


class ConsentNotice:
    """A small file that says whether there is consent now, for programs outside SentryPi.

    Suricata, Snort and Zeek capture by themselves. ``deploy/engines/consent_guard.py`` reads
    this file and lets an engine run only while it says yes. It holds the answer and nothing
    about people. No file, or one that cannot be read, means no.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._said: bool | None = None
        self._problem = ""

    def write(self, *, given: bool, now: float) -> bool:
        """Say it, if it is not what the file says already. False when that did not work."""
        if self._said is given and self.path.is_file():
            return True
        fresh = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fresh.write_text(json.dumps({"consent": given, "consent_version": CONSENT_VERSION, "since": now}),
                             encoding="utf-8")
            fresh.chmod(0o644)
            os.replace(fresh, self.path)
        except OSError as exc:
            self._said = None  # tried again in the next round
            if not given:
                with contextlib.suppress(OSError):
                    self.path.unlink()  # it must not go on saying yes
            if str(exc) != self._problem:
                log.error("cannot tell the detection engines about consent in %s: %s", self.path, exc)
            self._problem = str(exc)
            return False
        self._said, self._problem = given, ""
        return True
