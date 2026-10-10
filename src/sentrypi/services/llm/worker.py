"""M10 — LLM translation worker (FR-15 / NFR-08).

Shape of the thing: alerts go into an in-process queue; one worker thread translates
them; a validator either accepts the model's output or throws it away and uses the
template. The raw alert is stored and pushed to the UI *before* translation is even
attempted (T-UI-06: raw alert first, card appears later).

Three backends:

``template``  no model at all — the deterministic, reviewed sentences from
              ``templates.py``. This is the default and it is never a degraded mode;
              it is the specified fallback.
``llama``     Qwen2.5 INT4 through llama.cpp, loaded once at startup (the report
              requires the model be resident, not reloaded per alert).
``canned``    test double returning fixed text, so the validator can be tested
              against bad model output without a model.

Why the validator is strict: a small local model asked to write security advice for a
frightened homeowner will occasionally invent a threat, a link, or a call to action.
``OutputValidator`` is the last line of defence, and a rejection is a *normal* outcome
that falls back silently to the template.
"""

from __future__ import annotations

import logging
import queue
import re
import threading
import time
from pathlib import Path
from typing import Any, Protocol

from sentrypi.core.models import Alert
from sentrypi.services.llm.templates import render_template

log = logging.getLogger(__name__)

REQUIRED_FIELDS = ("WHAT HAPPENED:", "WHY IT MATTERS:", "WHAT TO DO:")

FORBIDDEN_WORDS = (
    "hacked", "hack", "compromised", "breach", "breached", "attacker", "victim",
    "pwned", "cybercriminal", "malware-infected", "exploited",
)

# A port/MAC/CVE may appear in the technical detail line, never as a sentence subject.
SUBJECT_PATTERNS = (
    re.compile(r"^(port\s+\d+|the port\s+\d+)", re.IGNORECASE),
    re.compile(r"^([0-9a-f]{2}:){5}", re.IGNORECASE),
    re.compile(r"^(cve-\d{4}-\d+)", re.IGNORECASE),
)

MAX_SENTENCES = 3


class TranslationBackend(Protocol):
    def translate(self, prompt: str, alert: Alert) -> str: ...

    @property
    def name(self) -> str: ...


class TemplateBackend:
    """Deterministic, dependency-free, always available."""

    @property
    def name(self) -> str:
        return "template"

    def translate(self, prompt: str, alert: Alert) -> str:
        return render_template(alert)


class CannedBackend:
    """Test double: returns exactly what it was told to return."""

    def __init__(self, text: str, delay_s: float = 0.0) -> None:
        self.text = text
        self.delay_s = delay_s
        self.calls = 0

    @property
    def name(self) -> str:
        return "canned"

    def translate(self, prompt: str, alert: Alert) -> str:
        self.calls += 1
        if self.delay_s:
            time.sleep(self.delay_s)
        return self.text


class LlamaBackend:
    """Qwen2.5 INT4 through llama.cpp. The model is loaded once, at construction."""

    def __init__(
        self,
        model_path: str | Path,
        *,
        n_ctx: int = 2048,
        n_threads: int = 4,
        max_tokens: int = 220,
        temperature: float = 0.2,
    ) -> None:
        from llama_cpp import Llama  # noqa: PLC0415 - optional heavy dependency

        path = Path(model_path)
        if not path.exists():
            raise FileNotFoundError(f"LLM model not found: {path}")
        started = time.monotonic()
        self._llm = Llama(
            model_path=str(path),
            n_ctx=n_ctx,
            n_threads=n_threads,
            verbose=False,
        )
        self.max_tokens = max_tokens
        self.temperature = temperature
        log.info("LLM loaded %s in %.1fs", path.name, time.monotonic() - started)

    @property
    def name(self) -> str:
        return "llama"

    def translate(self, prompt: str, alert: Alert) -> str:
        payload = alert.to_json()
        response = self._llm.create_chat_completion(
            messages=[
                {"role": "system", "content": prompt},
                {"role": "user", "content": f"Alert JSON:\n{payload}"},
            ],
            max_tokens=self.max_tokens,
            temperature=self.temperature,
        )
        return str(response["choices"][0]["message"]["content"]).strip()


class OutputValidator:
    """Accept model output only if it is safe, well-formed and short."""

    def __init__(
        self,
        *,
        forbidden: tuple[str, ...] = FORBIDDEN_WORDS,
        max_sentences: int = MAX_SENTENCES,
    ) -> None:
        self.forbidden = tuple(w.lower() for w in forbidden)
        self.max_sentences = max_sentences
        self.rejections: dict[str, int] = {}

    def validate(self, text: str) -> tuple[bool, str]:
        if not text or not text.strip():
            return False, "empty output"

        upper = text.upper()
        missing = [f for f in REQUIRED_FIELDS if f not in upper]
        if missing:
            return False, f"missing field(s): {', '.join(missing)}"

        lowered = text.lower()
        for word in self.forbidden:
            # Word-boundary-ish match so "hackathon" is not a rejection but "hacked" is.
            if re.search(rf"(?<![a-z]){re.escape(word)}(?![a-z])", lowered):
                return False, f"forbidden word: {word}"

        body = text
        if "technical detail:" in lowered:
            body = text[: lowered.index("technical detail:")]
        sentences = [s for s in re.split(r"(?<=[.!?])\s+", body.strip()) if s.strip()]
        # The three labelled fields each contain one sentence; more than that is a drift
        # from the format the prompt demands.
        if len(sentences) > self.max_sentences + 3:
            return False, f"too long: {len(sentences)} sentences"

        for line in body.splitlines():
            stripped = line.split(":", 1)[-1].strip() if ":" in line else line.strip()
            for pattern in SUBJECT_PATTERNS:
                if pattern.match(stripped):
                    return False, "technique identifier used as sentence subject"
        return True, "ok"

    def record_rejection(self, reason: str) -> None:
        self.rejections[reason] = self.rejections.get(reason, 0) + 1


class LlmWorker:
    """Single background thread draining the translation queue."""

    def __init__(
        self,
        *,
        backend: TranslationBackend,
        prompt_path: str | Path | None = None,
        validator: OutputValidator | None = None,
        on_translated: Any = None,
        enabled: bool = True,
        timeout_s: float = 30.0,
        queue_max: int = 500,
    ) -> None:
        self.backend = backend
        self.prompt = self._load_prompt(prompt_path)
        self.validator = validator or OutputValidator()
        self.on_translated = on_translated
        self.enabled = enabled
        self.timeout_s = timeout_s
        self._queue: queue.Queue[Alert] = queue.Queue(maxsize=queue_max)
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.stats: dict[str, int] = {
            "queued": 0, "translated": 0, "rejected": 0, "failed": 0, "fallback": 0, "dropped": 0,
        }
        self.degraded = False  # set when capacity is exceeded (FR-17 gate / NFR-04)

    # ------------------------------------------------------------------
    @staticmethod
    def _load_prompt(path: str | Path | None) -> str:
        if path is None:
            return "Translate the alert into at most three plain-English sentences."
        try:
            return Path(path).read_text(encoding="utf-8")
        except OSError:
            log.warning("translation prompt %s unreadable; using the built-in instruction", path)
            return "Translate the alert into at most three plain-English sentences."

    def set_enabled(self, enabled: bool) -> None:
        """FR-17: the Pro/Layman toggle also gates the LLM (no queue job when off)."""
        self.enabled = enabled

    def enqueue(self, alert: Alert) -> bool:
        if not self.enabled:
            self.stats["disabled"] = self.stats.get("disabled", 0) + 1
            return False
        try:
            self._queue.put_nowait(alert)
            self.stats["queued"] += 1
            return True
        except queue.Full:
            self.stats["dropped"] += 1
            log.warning("LLM queue full; using the template for %s", alert.alert_id)
            self._finish(alert, render_template(alert), "fallback")
            return False

    @property
    def pending(self) -> int:
        return self._queue.qsize()

    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="llm-worker", daemon=True)
        self._thread.start()
        log.info("LLM worker started (backend=%s, enabled=%s)", self.backend.name, self.enabled)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                alert = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self.translate_now(alert)
            except Exception:  # noqa: BLE001 - the worker must survive any backend fault
                self.stats["failed"] += 1
                log.exception("translation failed for %s", alert.alert_id)
                self._finish(alert, render_template(alert), "failed")
            finally:
                self._queue.task_done()

    def translate_now(self, alert: Alert) -> str:
        """Synchronous translation. Used by the worker and directly by tests."""
        skip = self.degraded or not self.enabled
        if not skip:
            try:
                raw = self.backend.translate(self.prompt, alert)
                ok, reason = self.validator.validate(raw)
                if ok:
                    self.stats["translated"] += 1
                    self._finish(alert, raw, "done")
                    return raw
                self.stats["rejected"] += 1
                self.validator.record_rejection(reason)
                log.info("translation for %s rejected (%s); using template", alert.alert_id, reason)
            except Exception:  # noqa: BLE001
                self.stats["failed"] += 1
                log.exception("backend %s raised for %s", self.backend.name, alert.alert_id)
        text = render_template(alert)
        self.stats["fallback"] += 1
        self._finish(alert, text, "done" if skip else "failed")
        return text

    def _finish(self, alert: Alert, text: str, status: str) -> None:
        if self.on_translated is not None:
            try:
                self.on_translated(alert.alert_id, text, status)
            except Exception:  # noqa: BLE001
                log.exception("failed to store translation for %s", alert.alert_id)

    def report(self) -> dict[str, Any]:
        return {
            "backend": self.backend.name,
            "enabled": self.enabled,
            "pending": self.pending,
            "degraded": self.degraded,
            "stats": dict(self.stats),
            "rejections": dict(self.validator.rejections),
        }


def build_backend(mode: str, model_path: str | Path | None) -> TranslationBackend:
    """``llama`` falls back to ``template`` with a loud warning, never a crash (NFR-08)."""
    if mode == "llama":
        try:
            if model_path is None:
                raise FileNotFoundError("no model path configured")
            return LlamaBackend(model_path)
        except Exception as exc:  # noqa: BLE001
            log.error(
                "LLM backend unavailable (%s). Translation falls back to reviewed templates; "
                "detection is unaffected.",
                exc,
            )
            return TemplateBackend()
    return TemplateBackend()
