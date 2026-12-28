"""M17 — onboarding (FR-03, FR-04, FR-20, FR-29).

The consent gate is the first thing in the code and the last thing that can be
skipped: ``advance`` refuses every step after ``consent`` until consent is recorded,
and there is no constructor argument, flag or environment variable that starts
monitoring without it (T-OB-01). That is a legal requirement in the report (§20.1),
so it is enforced structurally rather than by a checkbox in a template.

Scenario A (auto script) and Scenario B (AP + captive portal) are modelled as two
paths into the same state machine. The machine is what the tests exercise; the AP
driver is a HAL concern and is deliberately not faked into looking implemented.

The recovery key is minted here as a candidate. Persistence belongs to the auth
layer, which stores only its PBKDF2 digest — so "shown once" is enforced by
arithmetic, not by a flag someone could flip. This module never keeps the key.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from sentrypi.core.ids import new_token
from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.interfaces import AccessPointController

log = logging.getLogger(__name__)


class Step(str, Enum):
    CONSENT = "consent"
    ACCOUNT = "account"
    NETWORK = "network"
    REVIEW = "review"
    COMPLETE = "complete"


ORDER = [Step.CONSENT, Step.ACCOUNT, Step.NETWORK, Step.REVIEW, Step.COMPLETE]

CONSENT_TEXT = (
    "I confirm that I own or administer this network, and that I have authority to "
    "monitor the devices connected to it. I understand that SentryPi records network "
    "metadata (addresses, hostnames, traffic volumes and service announcements) from "
    "devices on this network, and that this data stays on the appliance. If I rent this "
    "property or share this connection, I confirm I have the right to monitor it."
)


class ConsentRequired(RuntimeError):
    """FR-29: monitoring cannot begin without an explicit ownership confirmation."""


class StepOutOfOrder(RuntimeError):
    """The wizard will not skip ahead."""


@dataclass
class OnboardingState:
    step: Step = Step.CONSENT
    consent: bool = False
    consent_at: float | None = None
    consent_by: str | None = None
    scenario: str = "A"
    default_mode: str = "layman"
    ap_ssid: str | None = None
    completed_at: float | None = None
    history: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step.value,
            "consent": self.consent,
            "consent_at": self.consent_at,
            "consent_by": self.consent_by,
            "scenario": self.scenario,
            "default_mode": self.default_mode,
            "ap_ssid": self.ap_ssid,
            "completed_at": self.completed_at,
            "history": list(self.history),
            "consent_text": CONSENT_TEXT,
            "steps": [s.value for s in ORDER],
        }


class OnboardingService:
    def __init__(
        self,
        *,
        devices: Any,
        access_point: AccessPointController | None = None,
        oui_registry_present: bool = False,
        topology: str = "behind_router",
        hal_mode: str = "mock",
    ) -> None:
        self.devices = devices
        self.access_point = access_point
        self.oui_registry_present = oui_registry_present
        self.topology = topology
        self.hal_mode = hal_mode
        self.state = OnboardingState()

    # ------------------------------------------------------------------
    def consent(self, *, actor: str, now: float) -> OnboardingState:
        # Re-recording consent (an idempotent retry from the wizard) must not rewind
        # the machine: it used to reset ``step`` to CONSENT after the operator had
        # already reached REVIEW.
        first_time = not self.state.consent
        self.state.consent = True
        self.state.consent_at = now
        self.state.consent_by = actor
        if first_time:
            self.state.history.append(f"consent recorded by {actor}")
        return self.state

    def require_consent(self) -> None:
        if not self.state.consent:
            raise ConsentRequired(
                "Monitoring cannot start until ownership of the network is confirmed (FR-29)."
            )

    # ------------------------------------------------------------------
    def begin(self, *, scenario: str, ssid: str = "SentryPi-Setup") -> OnboardingState:
        """Scenario A: the init script already built the bridge. Scenario B: AP wizard."""
        self.require_consent()
        if self.state.step is not Step.CONSENT:
            raise StepOutOfOrder(f"cannot begin from {self.state.step.value}")
        if scenario not in {"A", "B"}:
            raise ValueError("scenario must be 'A' or 'B'")
        self.state.scenario = scenario
        self.state.history.append(f"scenario {scenario} selected")
        if scenario == "B":
            if self.access_point is None:
                raise HalUnavailable("no access point controller available", operation="onboarding.ap")
            try:
                self.access_point.start_ap(ssid)
                self.state.ap_ssid = ssid
                self.state.history.append(f"setup AP '{ssid}' started")
            except HalUnavailable as exc:
                self.state.history.append(f"AP mode unavailable: {exc}")
                raise
        self.state.step = Step.ACCOUNT
        return self.state

    def finish_account(self, *, mode: str) -> OnboardingState:
        self.require_consent()
        # Only forward. Accepting ACCOUNT from NETWORK/REVIEW made editing the mode
        # rewind a finished wizard, and ``complete`` then silently marked a half-done
        # setup as done.
        if self.state.step is not Step.ACCOUNT:
            raise StepOutOfOrder(f"cannot finish the account step from {self.state.step.value}")
        if mode not in {"layman", "pro"}:
            raise ValueError("mode must be 'layman' or 'pro'")
        self.state.default_mode = mode
        self.state.history.append(f"default mode {mode}")
        self.state.step = Step.NETWORK
        return self.state

    def finish_network(self, *, devices_seen: int) -> OnboardingState:
        self.require_consent()
        if self.state.step is not Step.NETWORK:
            raise StepOutOfOrder(f"cannot finish the network step from {self.state.step.value}")
        self.state.history.append(f"network reviewed with {devices_seen} device(s) discovered")
        self.state.step = Step.REVIEW
        return self.state

    def complete(self, *, now: float) -> OnboardingState:
        self.require_consent()
        if self.state.step is not Step.REVIEW:
            raise StepOutOfOrder(f"cannot complete onboarding from {self.state.step.value}")
        if self.state.ap_ssid and self.access_point is not None:
            self.access_point.stop_ap()
            self.state.history.append("setup AP stopped")
        self.state.step = Step.COMPLETE
        self.state.completed_at = now
        self.state.history.append("onboarding complete")
        return self.state

    # ------------------------------------------------------------------
    def ready_for_monitoring(self) -> bool:
        """The single predicate the start-up path consults."""
        return self.state.consent and self.state.step is not Step.CONSENT

    def new_recovery_key(self) -> str:
        return new_token(20)

    def warnings(self) -> list[dict[str, str]]:
        """The unresolved open questions, surfaced where the user will see them."""
        out: list[dict[str, str]] = []
        if self.topology == "behind_router":
            out.append(
                {
                    "id": "OQ-01",
                    "level": "warning",
                    "title": "Placement limits per-device attribution",
                    "detail": (
                        "Placed between the modem and the router, the appliance sees a "
                        "single NAT'd address for the whole house. Per-device rules and "
                        "the behaviour model need the appliance downstream of the router, "
                        "or the router in bridge/AP mode."
                    ),
                }
            )
        out.append(
            {
                "id": "OQ-02",
                "level": "info",
                "title": "A powered-off appliance is not bypassed",
                "detail": (
                    "There is no automatic bypass. If the appliance loses power, reconnect "
                    "the router directly until a bypass relay is fitted."
                ),
            }
        )
        if not self.oui_registry_present:
            out.append(
                {
                    "id": "OUI",
                    "level": "info",
                    "title": "Full vendor database not installed",
                    "detail": (
                        "Only a small built-in list of common manufacturers is available. "
                        "Install the IEEE list (apt install ieee-data) to name more devices."
                    ),
                }
            )
        if self.hal_mode != "real":
            out.append(
                {
                    "id": "SIM",
                    "level": "info",
                    "title": f"Running in {self.hal_mode} mode",
                    "detail": "Bridge, capture and firewall effects are simulated on this machine.",
                }
            )
        return out

    def ntfy_qr_payload(self, topic: str) -> dict[str, str]:
        """FR-03: the ntfy subscription URL the owner scans at the end of setup."""
        return {
            "topic": topic,
            "subscribe_url": f"https://ntfy.sh/{topic}",
            "instructions": "Install the ntfy app, then subscribe to this topic to get alerts on your phone.",
        }

    def state_payload(self) -> dict[str, Any]:
        return {**self.state.to_dict(), "warnings": self.warnings()}
