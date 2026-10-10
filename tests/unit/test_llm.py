"""M10 — translation worker, validator and template fallback (T-LL-01…T-LL-04)."""

from __future__ import annotations

import pytest

from sentrypi.core.models import Alert, Severity
from sentrypi.services.llm.templates import TEMPLATES, render_template
from sentrypi.services.llm.worker import (
    CannedBackend,
    LlmWorker,
    OutputValidator,
    TemplateBackend,
    build_backend,
)

GOOD = (
    "WHAT HAPPENED: Your living room TV sent about 900 MB of data in one hour.\n"
    "WHY IT MATTERS: That is far more than it normally sends.\n"
    "WHAT TO DO: Check whether anyone started a large upload.\n"
    "Technical detail: rule SR-01"
)


def make_alert(rule_id="SR-01", severity=Severity.HIGH, **evidence):
    return Alert(
        alert_id="al-1", ts=1_700_000_000.0, severity=severity,
        title="Outbound volume high", description="A device sent a lot of data.",
        source="rules", device_id="dev-1", device_name="living-room-tv",
        rule_id=rule_id, evidence={"observed": 943_718_400, "threshold": 524_288_000, **evidence},
    )


class TestValidator:
    def test_t_ll_01_a_well_formed_answer_is_accepted(self):
        ok, reason = OutputValidator().validate(GOOD)
        assert ok, reason

    def test_t_ll_01_missing_fields_are_rejected(self):
        ok, reason = OutputValidator().validate("WHAT HAPPENED: something happened.")
        assert not ok and "missing field" in reason

    def test_empty_output_is_rejected(self):
        ok, reason = OutputValidator().validate("")
        assert not ok and reason == "empty output"

    @pytest.mark.parametrize(
        "word", ["hacked", "compromised", "breached", "attacker", "victim", "exploited"]
    )
    def test_t_ll_02_forbidden_words_are_rejected(self, word):
        text = GOOD.replace("That is far more than it normally sends.", f"It was {word}.")
        ok, reason = OutputValidator().validate(text)
        assert not ok, f"{word!r} must be rejected"
        assert "forbidden word" in reason

    def test_similar_but_innocent_words_survive(self):
        text = GOOD.replace(
            "Check whether anyone started a large upload.",
            "The device is running a hackathon dashboard.",
        )
        ok, reason = OutputValidator().validate(text)
        assert ok, reason

    def test_a_port_number_may_not_be_the_subject_of_a_sentence(self):
        text = (
            "WHAT HAPPENED: Port 23 was contacted.\n"
            "WHY IT MATTERS: This is used by remote-control tools.\n"
            "WHAT TO DO: Change the password."
        )
        ok, reason = OutputValidator().validate(text)
        assert not ok and "subject" in reason

    def test_a_mac_address_may_not_be_the_subject_of_a_sentence(self):
        text = (
            "WHAT HAPPENED: B8:27:EB:11:22:33 sent data.\n"
            "WHY IT MATTERS: Unusual.\n"
            "WHAT TO DO: Check it."
        )
        ok, reason = OutputValidator().validate(text)
        assert not ok

    def test_a_cve_may_not_be_the_subject_of_a_sentence(self):
        text = (
            "WHAT HAPPENED: CVE-2024-1234 affects this device.\n"
            "WHY IT MATTERS: It is serious.\n"
            "WHAT TO DO: Update."
        )
        ok, reason = OutputValidator().validate(text)
        assert not ok

    def test_a_rambling_answer_is_rejected(self):
        text = (
            "WHAT HAPPENED: Something happened. Then something else. And another thing. "
            "Also this. And that. Plus more. And yet more. Finally, the end.\n"
            "WHY IT MATTERS: Reasons.\n"
            "WHAT TO DO: Act."
        )
        ok, reason = OutputValidator().validate(text)
        assert not ok and "too long" in reason

    def test_rejections_are_counted_by_reason(self):
        validator = OutputValidator()
        for _ in range(3):
            validator.validate("nonsense")
            ok, reason = validator.validate("nonsense")
            validator.record_rejection(reason)
        assert sum(validator.rejections.values()) == 3


class TestTemplates:
    def test_every_rule_has_a_reviewed_template(self, config_dir):
        from sentrypi.services.rules.engine import load_rules

        rules = load_rules(config_dir / "static_rules.yaml")
        missing = [r.id for r in rules if r.id not in TEMPLATES]
        assert missing == [], f"rules without a plain-English template: {missing}"

    def test_rendering_produces_the_three_field_shape(self):
        text = render_template(make_alert())
        assert text.startswith("WHAT HAPPENED:")
        assert "WHY IT MATTERS:" in text
        assert "WHAT TO DO:" in text
        assert "Technical detail:" in text

    def test_rendering_uses_bytes_not_raw_numbers_in_the_sentence(self):
        text = render_template(make_alert())
        headline = text.splitlines()[0]
        assert "943718400" not in headline
        assert "MB" in headline

    def test_technical_detail_carries_the_rule_and_evidence(self):
        text = render_template(make_alert())
        detail = text.split("Technical detail:")[1]
        assert "SR-01" in detail and "observed" in detail

    def test_an_unknown_rule_still_renders_something_useful(self):
        text = render_template(make_alert(rule_id="SR-99"))
        assert "WHAT HAPPENED:" in text

    def test_templates_never_use_forbidden_language(self):
        validator = OutputValidator()
        for rule_id in TEMPLATES:
            text = render_template(make_alert(rule_id=rule_id))
            for word in validator.forbidden:
                assert word not in text.lower(), f"{rule_id} template contains {word!r}"


class TestWorker:
    def test_t_ll_03_a_good_model_answer_is_stored(self):
        stored = []
        worker = LlmWorker(
            backend=CannedBackend(GOOD),
            on_translated=lambda alert_id, text, status: stored.append((alert_id, text, status)),
        )
        text = worker.translate_now(make_alert())
        assert text == GOOD
        assert stored == [("al-1", GOOD, "done")]
        assert worker.stats["translated"] == 1
        assert worker.stats["rejected"] == 0

    def test_t_ll_02_bad_model_output_falls_back_to_the_template(self):
        stored = []
        bad = (
            "WHAT HAPPENED: Your network was hacked.\n"
            "WHY IT MATTERS: An attacker is inside.\n"
            "WHAT TO DO: Disconnect everything."
        )
        worker = LlmWorker(
            backend=CannedBackend(bad),
            on_translated=lambda alert_id, text, status: stored.append((alert_id, text, status)),
        )
        text = worker.translate_now(make_alert())
        assert text != bad
        assert text.startswith("WHAT HAPPENED:")
        assert "hacked" not in text.lower()
        assert worker.stats["rejected"] == 1
        assert stored[0][2] == "failed"

    def test_a_backend_that_raises_still_produces_a_card(self):
        class Exploding:
            name = "exploding"

            def translate(self, prompt, alert):
                raise RuntimeError("model fell over")

        stored = []
        worker = LlmWorker(
            backend=Exploding(),
            on_translated=lambda alert_id, text, status: stored.append((alert_id, text, status)),
        )
        text = worker.translate_now(make_alert())
        assert text.startswith("WHAT HAPPENED:")
        assert worker.stats["failed"] == 1

    def test_t_ll_04_disabled_worker_queues_nothing(self):
        worker = LlmWorker(backend=TemplateBackend(), enabled=False)
        assert worker.enqueue(make_alert()) is False
        assert worker.pending == 0
        assert worker.stats["disabled"] == 1

    def test_template_backend_needs_no_configuration(self):
        worker = LlmWorker(backend=TemplateBackend())
        assert worker.translate_now(make_alert())

    def test_build_backend_falls_back_when_llama_is_unavailable(self):
        """NFR-08: a missing model must degrade, never fail."""
        backend = build_backend("llama", model_path="/nonexistent/model.gguf")
        assert backend.name == "template"

    def test_requesting_llama_without_a_path_is_still_safe(self):
        assert build_backend("llama", None).name == "template"

    def test_the_prompt_is_loaded_from_config(self, config_dir):
        worker = LlmWorker(backend=TemplateBackend(), prompt_path=config_dir / "translation.md")
        assert "WHAT HAPPENED" in worker.prompt
        assert "Never invent facts" in worker.prompt

    def test_a_missing_prompt_falls_back_to_a_built_in_instruction(self, tmp_path):
        worker = LlmWorker(backend=TemplateBackend(), prompt_path=tmp_path / "nope.md")
        assert "plain-English" in worker.prompt

    def test_worker_thread_drains_the_queue(self):
        stored = []
        backend = CannedBackend(GOOD)
        worker = LlmWorker(
            backend=backend,
            on_translated=lambda alert_id, text, status: stored.append(alert_id),
        )
        worker.start()
        try:
            assert worker.enqueue(make_alert()) is True
            for _ in range(80):
                if stored:
                    break
                import time

                time.sleep(0.02)
        finally:
            worker.stop()
        assert stored == ["al-1"]
        assert backend.calls == 1

    def test_report_exposes_rejection_reasons_for_operators(self):
        worker = LlmWorker(backend=CannedBackend("junk"))
        worker.translate_now(make_alert())
        report = worker.report()
        assert report["backend"] == "canned"
        assert report["rejections"]
