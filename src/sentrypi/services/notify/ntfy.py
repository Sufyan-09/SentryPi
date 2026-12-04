"""M14 — notifications (FR-23, FR-24).

ntfy by default, WhatsApp opt-in with ntfy as the fallback. Three constraints shape
this module, all of them from the report:

* **Only HIGH and above is pushed.** Medium stays in the dashboard (FR-23). This is
  enforced by the pipeline, and re-asserted here so a direct caller cannot spam a phone.
* **The payload is data-minimised (NFR-02 / T-NT-02).** The notification carries the
  plain-English summary and a category word. It never carries a MAC, an internal IP, a
  rule id, or a CVE. That is also why the topic is ``sentrypi-<hash(serial)>`` and not
  the serial: the topic is a public channel on ntfy.sh.
* **A failed channel must not lose the alert.** WhatsApp falls back to ntfy; ntfy
  failure is logged and counted, and the alert is already in the database either way.
"""

from __future__ import annotations

import logging
import queue
import secrets
import threading
from dataclasses import dataclass
from typing import Any, Protocol

import requests

from sentrypi.core.ids import topic_hash
from sentrypi.core.models import Alert, Severity

log = logging.getLogger(__name__)

CATEGORY_WORDS = {
    "rules": "network activity",
    "anomaly": "unusual behaviour",
    "suricata": "intrusion signature",
    "scan": "vulnerability finding",
    "health": "appliance health",
    "system": "system notice",
    "ota": "software update",
}

TTL_SECONDS = {
    Severity.CRITICAL: 86400,
    Severity.HIGH: 43200,
    Severity.MEDIUM: 21600,
    Severity.LOW: 3600,
    Severity.INFO: 3600,
}

NTFY_PRIORITY = {
    Severity.CRITICAL: "5",
    Severity.HIGH: "4",
    Severity.MEDIUM: "3",
    Severity.LOW: "2",
    Severity.INFO: "1",
}


class Notifier(Protocol):
    def send_alert(self, alert: Alert) -> bool: ...

    def available(self) -> bool: ...


class QueuedNotifier:
    """Hands alerts to a background thread so the detection tick never blocks.

    A push endpoint that takes eight seconds to time out used to stall capture and
    rule evaluation for every HIGH alert. Dropping is preferable to stalling; the
    alert is already stored and visible in the dashboard either way.
    """

    def __init__(self, inner: Notifier, *, maxsize: int = 200) -> None:
        self.inner = inner
        self._queue: queue.Queue[Alert] = queue.Queue(maxsize=maxsize)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.dropped = 0
        self.failed = 0

    def available(self) -> bool:
        return self.inner.available()

    def send_alert(self, alert: Alert) -> bool:
        self._ensure_started()
        try:
            self._queue.put_nowait(alert)
            return True
        except queue.Full:
            self.dropped += 1
            log.warning("notification queue full; dropping push for %s", alert.alert_id)
            return False

    def _ensure_started(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name="sentrypi-notify", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                alert = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            try:
                self.inner.send_alert(alert)
            except Exception:  # noqa: BLE001 - the worker must survive a bad endpoint
                self.failed += 1
                log.exception("notification failed for %s", alert.alert_id)
            finally:
                self._queue.task_done()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None


class NullNotifier:
    """Used in tests and when notifications are switched off."""

    def __init__(self) -> None:
        self.sent: list[Alert] = []

    def send_alert(self, alert: Alert) -> bool:
        self.sent.append(alert)
        return True

    def available(self) -> bool:
        return True


class NtfyNotifier:
    """Publishes to an ntfy topic. Topic suffix is a random secret, never the serial.

    The topic is ``{topic_prefix}-{sha256(topic_secret)[:16]}`` so the raw secret
    never appears in the topic name, while remaining unguessable (T-NT-04).
    """

    def __init__(
        self,
        *,
        base_url: str = "https://ntfy.sh",
        topic_prefix: str = "sentrypi",
        topic_secret: str = "",
        session: requests.Session | None = None,
        timeout_s: float = 8.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.topic_secret = topic_secret or secrets.token_urlsafe(24)
        # Derive the topic suffix from the secret so the secret itself is never
        # transmitted or visible in the topic name.
        self.topic = f"{topic_prefix}-{topic_hash(self.topic_secret)}"
        self.priority = NTFY_PRIORITY
        self.timeout_s = timeout_s
        self.session = session or requests.Session()
        self.sent = 0
        self.failures = 0

    def available(self) -> bool:
        return True

    def endpoint(self) -> str:
        return f"{self.base_url}/{self.topic}"

    def send_alert(self, alert: Alert) -> bool:
        if alert.severity < Severity.HIGH:
            return False
        return self.send(
            title=self._title(alert),
            body=self._body(alert),
            priority=self.priority.get(alert.severity, "3"),
            ttl=TTL_SECONDS.get(alert.severity, 3600),
            tags=self._tags(alert),
        )

    def send(self, *, title: str, body: str, priority: str = "3", ttl: int = 3600,
             tags: list[str] | None = None) -> bool:
        headers = {
            "Title": _ascii(title),
            "Priority": priority,
            "TTL": str(ttl),
        }
        if tags:
            headers["Tags"] = ",".join(tags)
        try:
            response = self.session.post(
                self.endpoint(), data=body.encode("utf-8"), headers=headers, timeout=self.timeout_s
            )
            response.raise_for_status()
            self.sent += 1
            return True
        except requests.RequestException as exc:
            self.failures += 1
            log.warning("ntfy publish failed: %s", exc)
            return False

    @staticmethod
    def _title(alert: Alert) -> str:
        # Device names can contain non-latin1 characters; ntfy headers are latin1.
        return f"SentryPi: {CATEGORY_WORDS.get(alert.source, 'alert')}"

    @staticmethod
    def _body(alert: Alert) -> str:
        """Summary text only — no MAC, no internal IP, no rule id (T-NT-02)."""
        summary = alert.translation or alert.description or alert.title
        first = summary.splitlines()[0] if summary else ""
        for prefix in ("WHAT HAPPENED:",):
            if first.upper().startswith(prefix):
                first = first[len(prefix):].strip()
        device = _safe_device_name(alert.device_name)
        return f"{device}: {first}"[:400]

    @staticmethod
    def _tags(alert: Alert) -> list[str]:
        if alert.severity is Severity.CRITICAL:
            return ["rotating_light"]
        if alert.severity is Severity.HIGH:
            return ["warning"]
        return ["information_source"]


class WhatsAppNotifier:
    """WhatsApp Business Cloud API, with fallback (FR-24)."""

    def __init__(
        self,
        *,
        phone_id: str,
        token: str,
        recipient: str,
        fallback: NtfyNotifier | None = None,
        session: requests.Session | None = None,
        timeout_s: float = 10.0,
    ) -> None:
        self.phone_id = phone_id
        self.token = token
        self.recipient = recipient
        self.fallback = fallback
        self.timeout_s = timeout_s
        self.session = session or requests.Session()
        self.token_invalid = False
        self.failures = 0

    def available(self) -> bool:
        return bool(self.phone_id and self.token and self.recipient) and not self.token_invalid

    def send_alert(self, alert: Alert) -> bool:
        if alert.severity < Severity.HIGH:
            return False
        return self.send(NtfyNotifier._title(alert), NtfyNotifier._body(alert))

    def send(self, title: str, body: str) -> bool:
        if not self.available():
            return self._fallback(f"{title}: {body}")
        url = f"https://graph.facebook.com/v19.0/{self.phone_id}/messages"
        payload: dict[str, Any] = {
            "messaging_product": "whatsapp",
            "to": self.recipient,
            "type": "text",
            "text": {"body": f"{title}\n{body}"[:900]},
        }
        try:
            response = self.session.post(
                url,
                json=payload,
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=self.timeout_s,
            )
        except requests.RequestException as exc:
            self.failures += 1
            log.warning("WhatsApp send failed: %s", exc)
            return self._fallback(f"{title}: {body}")
        if response.status_code in {401, 403}:
            # T-NT-03: the token expired. Stop trying and say so once.
            self.token_invalid = True
            log.error("WhatsApp token rejected (%s); falling back to ntfy", response.status_code)
            return self._fallback(f"{title}: {body}")
        if response.status_code >= 400:
            self.failures += 1
            log.warning("WhatsApp error %s: %s", response.status_code, response.text[:200])
            return self._fallback(f"{title}: {body}")
        return True

    def _fallback(self, text: str) -> bool:
        if self.fallback is None:
            return False
        log.info("WhatsApp unavailable; using fallback notifier")
        return self.fallback.send(
            title="SentryPi", body=text, priority="4", ttl=43200, tags=["warning"]
        )


@dataclass
class NotifierReport:
    primary: str
    fallback: str | None
    enabled: bool


def build_notifier(
    settings: Any,
    *,
    session: requests.Session | None = None,
    settings_repo: Any = None,
) -> Notifier:
    """Pick the notifier from configuration; always returns something usable.

    On first call, generates a random ntfy topic secret and persists it in the
    settings repository so the topic is stable across restarts but unpredictable
    to third parties (T-NT-04).
    """
    topic_secret = getattr(settings, "ntfy_topic_secret", "") or ""
    if settings_repo is None:
        settings_repo = getattr(settings, "settings_repo", None)
    if not topic_secret and settings_repo is not None:
        topic_secret = settings_repo.get("ntfy_topic_secret", "")
    if not topic_secret:
        topic_secret = secrets.token_urlsafe(24)
        if settings_repo is not None:
            settings_repo.set("ntfy_topic_secret", topic_secret)

    ntfy = NtfyNotifier(
        base_url=settings.ntfy_base,
        topic_prefix=settings.ntfy_topic_prefix,
        topic_secret=topic_secret,
        session=session,
    )
    if getattr(settings, "whatsapp_enabled", False) and getattr(settings, "whatsapp_token", ""):
        return WhatsAppNotifier(
            phone_id=settings.whatsapp_phone_id,
            token=settings.whatsapp_token,
            recipient=settings.whatsapp_to,
            fallback=ntfy,
            session=session,
        )
    return ntfy


def _safe_device_name(name: str | None) -> str:
    if not name:
        return "A device"
    # MACs and bare IPs must not reach a third party (NFR-02).
    import re

    if re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", name):
        return "A device"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", name):
        return "A device"
    return name[:60]


def _ascii(value: str) -> str:
    return value.encode("ascii", "replace").decode("ascii")
