"""M17 — onboarding and the consent gate (FR-03, FR-04, FR-20, FR-29, T-OB-01).

The step machine had no tests at all, which is how three ordering bugs survived:

* ``complete()`` accepted *any* step, so a wizard stopped after consent was recorded
  as finished (the dashboard then treats onboarding as done);
* ``finish_account()`` accepted REVIEW and rewound it to NETWORK;
* re-recording consent reset the machine to CONSENT.

These tests pin the gate and the forward-only ordering.
"""

from __future__ import annotations

import re

import pytest

from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.mock.drivers import MockAccessPoint
from sentrypi.services.onboarding.service import (
    CONSENT_TEXT,
    ConsentRequired,
    OnboardingService,
    Step,
    StepOutOfOrder,
)


def service(**kwargs) -> OnboardingService:
    return OnboardingService(devices=object(), **kwargs)


def advance_to_review(svc: OnboardingService) -> OnboardingService:
    svc.consent(actor="owner", now=100.0)
    svc.begin(scenario="A")
    svc.finish_account(mode="layman")
    svc.finish_network(devices_seen=4)
    return svc


class TestConsentGate:
    def test_t_ob_01_nothing_advances_without_consent(self):
        svc = service()
        assert svc.ready_for_monitoring() is False

        with pytest.raises(ConsentRequired):
            svc.begin(scenario="A")
        with pytest.raises(ConsentRequired):
            svc.finish_account(mode="layman")
        with pytest.raises(ConsentRequired):
            svc.finish_network(devices_seen=0)
        with pytest.raises(ConsentRequired):
            svc.complete(now=200.0)
        assert svc.state.step is Step.CONSENT

    def test_consent_is_recorded_with_actor_and_time(self):
        svc = service()
        svc.consent(actor="abhi", now=123.0)
        assert svc.state.consent is True
        assert svc.state.consent_at == 123.0
        assert svc.state.consent_by == "abhi"
        assert "consent recorded by abhi" in svc.state.history
        assert svc.ready_for_monitoring() is False, "consent alone does not start the wizard"

    def test_repeating_consent_does_not_rewind_the_machine(self):
        svc = advance_to_review(service())
        svc.consent(actor="owner", now=300.0)
        assert svc.state.step is Step.REVIEW
        assert svc.state.consent_at == 300.0, "a retry refreshes the timestamp"
        svc.complete(now=400.0)
        assert svc.state.step is Step.COMPLETE


class TestScenarioA:
    def test_the_happy_path_reaches_complete(self):
        svc = advance_to_review(service())
        assert svc.state.step is Step.REVIEW
        svc.complete(now=500.0)

        assert svc.state.step is Step.COMPLETE
        assert svc.state.completed_at == 500.0
        assert svc.ready_for_monitoring() is True
        assert svc.state.history[-1] == "onboarding complete"
        assert svc.state.default_mode == "layman"

    def test_a_step_cannot_be_replayed_or_skipped(self):
        svc = service()
        svc.consent(actor="owner", now=1.0)

        with pytest.raises(StepOutOfOrder):
            svc.finish_account(mode="layman")  # nothing began yet

        svc.begin(scenario="A")
        with pytest.raises(StepOutOfOrder):
            svc.begin(scenario="A")
        with pytest.raises(StepOutOfOrder):
            svc.finish_network(devices_seen=1)
        with pytest.raises(StepOutOfOrder):
            svc.complete(now=2.0)

        svc.finish_account(mode="pro")
        assert svc.state.default_mode == "pro"
        with pytest.raises(StepOutOfOrder):
            svc.complete(now=2.0)  # the network step has not been reviewed

        svc.finish_network(devices_seen=2)
        with pytest.raises(StepOutOfOrder):
            svc.finish_account(mode="layman")  # no rewinding from REVIEW
        with pytest.raises(StepOutOfOrder):
            svc.finish_network(devices_seen=2)

        svc.complete(now=3.0)
        with pytest.raises(StepOutOfOrder):
            svc.complete(now=4.0)

    def test_invalid_inputs_are_rejected_before_state_changes(self):
        svc = service()
        svc.consent(actor="owner", now=1.0)
        with pytest.raises(ValueError):
            svc.begin(scenario="C")
        svc.begin(scenario="A")
        with pytest.raises(ValueError):
            svc.finish_account(mode="expert")
        assert svc.state.step is Step.ACCOUNT


class TestScenarioB:
    def test_the_setup_ap_is_started_and_stopped(self):
        ap = MockAccessPoint()
        svc = service(access_point=ap)
        svc.consent(actor="owner", now=1.0)
        svc.begin(scenario="B", ssid="SentryPi-Setup")
        assert ap.state == "up" and ap.ssid == "SentryPi-Setup"
        assert svc.state.ap_ssid == "SentryPi-Setup"

        svc.finish_account(mode="layman")
        svc.finish_network(devices_seen=1)
        svc.complete(now=9.0)
        assert ap.state == "down"
        assert ap.transitions == ["ap:SentryPi-Setup", "ap:down"]

    def test_scenario_b_without_a_controller_is_unavailable(self):
        svc = service(access_point=None)
        svc.consent(actor="owner", now=1.0)
        with pytest.raises(HalUnavailable):
            svc.begin(scenario="B")
        assert svc.state.step is Step.CONSENT, "a failed AP start must not advance"


class TestPayloads:
    def test_warnings_describe_this_installation(self):
        warnings = service(topology="behind_router", oui_registry_present=False, hal_mode="mock").warnings()
        ids = [w["id"] for w in warnings]
        assert ids == ["OQ-01", "OQ-02", "OUI", "SIM"]

        quiet = service(
            topology="behind_router_downstream", oui_registry_present=True, hal_mode="real"
        ).warnings()
        assert [w["id"] for w in quiet] == ["OQ-02"]

    def test_state_payload_is_self_describing(self):
        svc = advance_to_review(service())
        payload = svc.state_payload()
        assert payload["step"] == "review"
        assert payload["consent_text"] == CONSENT_TEXT
        assert payload["steps"] == ["consent", "account", "network", "review", "complete"]
        assert payload["warnings"], "the UI needs the open questions alongside the state"

    def test_ntfy_payload_points_at_the_topic(self):
        payload = service().ntfy_qr_payload("sentrypi-abc123")
        assert payload["subscribe_url"] == "https://ntfy.sh/sentrypi-abc123"
        assert payload["topic"] == "sentrypi-abc123"

    def test_recovery_keys_are_unique_and_url_safe(self):
        svc = service()
        keys = {svc.new_recovery_key() for _ in range(100)}
        assert len(keys) == 100
        for key in keys:
            assert len(key) >= 20
            assert re.fullmatch(r"[A-Za-z0-9_-]+", key), key
