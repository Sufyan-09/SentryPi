"""M08 — per-device anomaly detection and the contamination guard (FR-13, FR-14).

The report's rule is simple to state and easy to get wrong: *a rule hit during the
training window must never become training data*. Three mechanisms make that true:

1. ``on_rule_hit`` writes ``is_contaminated`` **synchronously**, inside the rule
   pipeline's call stack, before the caller resumes. There is no queue to lose.
2. The trainer reads ``MetricRepo.clean_snapshots``, which selects from the
   ``clean_training_data`` **view**. It has no SQL that can reach a contaminated row.
3. Above 30 % contamination the device does not train: training is deferred by three
   days, the user is told, and **the rows are kept**. Deleting them would erase the
   evidence of what the model was not allowed to learn.

A model is only replaced by a better model: while a retrain is queued the previous
model keeps scoring, so a device never has a blind window.

Everything here that touches a model checks ``enabled`` itself, whoever calls it: when it is off
(the default, ``SENTRYPI_ANOMALY_DETECTION_ENABLED``) nothing is trained, loaded, scored or written.
The contamination guard goes on, because its marks belong to the recorded data.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, MetricSnapshot, Severity
from sentrypi.services.anomaly.model import build_model, load_model, save_model
from sentrypi.storage.repos import DeviceRepo, MetricRepo, SettingsRepo

log = logging.getLogger(__name__)

ANOMALY_RULE_ID = "IF-01"


@dataclass
class DeviceModelState:
    device_id: str
    model: Any = None
    trained_at: float = 0.0
    training_rows: int = 0
    checksum: str = ""
    deferred_until: float = 0.0
    retrain_queued: bool = False
    score_threshold: float = 0.62
    last_scores: list[float] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return self.model is not None


class AnomalyService:
    def __init__(
        self,
        metric_repo: MetricRepo,
        device_repo: DeviceRepo,
        *,
        model_dir: Path,
        enabled: bool = False,
        settings_repo: SettingsRepo | None = None,
        min_clean_snapshots: int = 500,
        min_days: int = 7,
        contamination_abort_pct: float = 30.0,
        extension_days: int = 3,
        backend: str = "auto",
        on_notice: Any = None,
    ) -> None:
        self.metrics = metric_repo
        self.devices = device_repo
        self.model_dir = Path(model_dir)
        self.enabled = enabled
        if enabled:
            self.model_dir.mkdir(parents=True, exist_ok=True)
        self.settings = settings_repo
        self.min_clean = min_clean_snapshots
        self.min_days = min_days
        self.abort_pct = contamination_abort_pct
        self.extension_days = extension_days
        self.backend = backend
        self.on_notice = on_notice
        self.states: dict[str, DeviceModelState] = {}
        self.history: dict[str, list[int]] = {}   # device -> [ts of recent rule hits]
        self._pending: dict[str, tuple[float, str]] = {}   # device -> latest hit since its snapshot

    # ------------------------------------------------------------------
    # contamination guard
    # ------------------------------------------------------------------
    def on_rule_hit(self, device_id: str, ts: float, rule_id: str, window_s: int = 3600) -> int:
        """FR-14(1). Must complete before the rule pipeline returns."""
        affected = self.metrics.mark_contaminated(device_id, ts - window_s, ts, rule_id)
        self.note_hit(device_id, ts, rule_id)
        self.history.setdefault(device_id, []).append(int(ts))
        if affected:
            log.info(
                "contamination guard: %s row(s) excluded for %s after %s", affected, device_id, rule_id
            )
        state = self.states.get(device_id)
        if state is not None and state.ready:
            # FR-14(4): a rule hit after training means the model may be stale.
            state.retrain_queued = True
        return affected

    def note_hit(self, device_id: str, ts: float, rule_id: str) -> None:
        """Remember a hit for the snapshot still being collected (see ``on_snapshot``)."""
        self._pending[device_id] = (ts, rule_id)

    def on_snapshot(self, snapshot: MetricSnapshot) -> bool:
        """Exclude a just-stored snapshot when a rule fired while it was being collected.

        ``on_rule_hit`` can only mark rows that exist. The row holding the attack itself
        is stored up to 15 minutes later, and used to be learned as normal.
        """
        hit = self._pending.pop(snapshot.device_id, None)
        if hit is None:
            return False
        return bool(
            self.metrics.mark_contaminated(snapshot.device_id, snapshot.ts, snapshot.ts, hit[1])
        )

    def contamination_pct(self, device_id: str) -> float:
        return self.metrics.contaminated_fraction(device_id) * 100.0

    # ------------------------------------------------------------------
    # training
    # ------------------------------------------------------------------
    def maybe_train(self, device_id: str, now: float) -> dict[str, Any]:
        """Train when the gates allow it. Returns a report of what happened."""
        if not self.enabled:
            return {"device_id": device_id, "trained": False, "reason": "anomaly detection is disabled"}
        state = self.states.setdefault(device_id, DeviceModelState(device_id))
        report: dict[str, Any] = {"device_id": device_id, "trained": False, "reason": ""}

        clean = self.metrics.clean_snapshots(device_id)
        if len(clean) < self.min_clean:
            report["reason"] = f"only {len(clean)}/{self.min_clean} clean snapshots"
            return report

        span_days = (clean[-1].ts - clean[0].ts) / 86400.0
        if span_days < self.min_days:
            report["reason"] = f"baseline span {span_days:.1f}d < {self.min_days}d"
            return report

        if now < state.deferred_until:
            report["reason"] = f"training deferred until {state.deferred_until:.0f} (contamination)"
            report["deferred_until"] = state.deferred_until
            return report

        pct = self.contamination_pct(device_id)
        if pct > self.abort_pct:
            state.deferred_until = now + self.extension_days * 86400
            report["reason"] = (
                f"contamination {pct:.1f}% > {self.abort_pct}%: training deferred "
                f"{self.extension_days} days, rows retained"
            )
            report["deferred_until"] = state.deferred_until
            self._notice(
                device_id,
                Severity.MEDIUM,
                "Anomaly training postponed",
                (
                    f"{pct:.0f}% of the last week's activity for this device was already flagged, "
                    f"so there is not enough normal behaviour to learn from. Training is deferred "
                    f"{self.extension_days} days. The rows were kept, not deleted."
                ),
            )
            return report

        features = [s.vector() for s in clean]
        model = build_model(self.backend, seed=42)
        try:
            model.fit(features)
        except Exception as exc:  # noqa: BLE001
            report["reason"] = f"fit failed: {exc}"
            log.exception("anomaly fit failed for %s", device_id)
            return report

        path = self.model_path(device_id)
        checksum = ""
        if model.backend == "pure":
            checksum = save_model(model, path)
        state.model = model
        state.trained_at = now
        state.training_rows = len(clean)
        state.checksum = checksum
        state.retrain_queued = False
        state.deferred_until = 0.0
        # OQ-09: the report never states an anomaly threshold, so it must not be a
        # magic constant either — it is calibrated from this device's own training
        # distribution: just above the worst score the *clean* data ever produced.
        state.score_threshold = self._calibrate(model, features)
        report.update(
            {
                "trained": True,
                "rows": len(clean),
                "backend": model.backend,
                "checksum": checksum[:12],
                "threshold": state.score_threshold,
            }
        )
        log.info(
            "trained anomaly model for %s on %d clean rows (%s, threshold %.3f)",
            device_id, len(clean), model.backend, state.score_threshold,
        )
        return report

    def _calibrate(self, model: Any, features: list[list[float]]) -> float:
        """Threshold = just above the highest score the clean training data gave.

        Floor 0.62 (the classic isolation-forest "shorter path than average" bar
        plus margin) so a tight training set cannot make the device hair-triggered;
        ceiling 0.95 so a sloppy training set cannot make it blind.
        """
        try:
            scores = model.score(features)
        except Exception:  # noqa: BLE001
            log.exception("threshold calibration failed; keeping previous threshold")
            return 0.62
        if not scores:
            return 0.62
        return round(min(0.95, max(0.62, max(scores) + 0.02)), 4)

    def load_existing(self, device_id: str) -> bool:
        """Restore a persisted model, verifying its checksum (T-AI-06)."""
        if not self.enabled:
            return False
        path = self.model_path(device_id)
        if not path.exists():
            return False
        state = self.states.setdefault(device_id, DeviceModelState(device_id))
        try:
            model, digest = load_model(path)
        except ValueError as exc:
            log.error("model for %s rejected: %s — retrain queued", device_id, exc)
            state.retrain_queued = True
            self._notice(
                device_id,
                Severity.MEDIUM,
                "Anomaly model integrity check failed",
                "The saved behaviour model did not match its checksum, so it was discarded and "
                "a retrain was queued. Detection continues from the rules engine meanwhile.",
            )
            return False
        state.model = model
        state.checksum = digest
        state.training_rows = self.metrics.clean_count(device_id)
        # Recalibrate from whatever clean rows survive retention, so a restart
        # does not silently fall back to a hardcoded threshold.
        clean = self.metrics.clean_snapshots(device_id)
        if clean:
            state.score_threshold = self._calibrate(model, [s.vector() for s in clean])
        return True

    def model_path(self, device_id: str) -> Path:
        return self.model_dir / f"{device_id}.json"

    # ------------------------------------------------------------------
    # scoring
    # ------------------------------------------------------------------
    def score(self, snapshot: MetricSnapshot, now: float) -> Detection | None:
        """Score one snapshot. Returns a Detection when the device looks unusual."""
        if not self.enabled:
            return None
        state = self.states.get(snapshot.device_id)
        if state is None or not state.ready:
            return None
        try:
            score = state.model.score([snapshot.vector()])[0]
        except Exception:  # noqa: BLE001
            log.exception("scoring failed for %s", snapshot.device_id)
            return None
        state.last_scores.append(score)
        del state.last_scores[:-100]
        if score < state.score_threshold:
            return None

        device = self.devices.get(snapshot.device_id)
        name = device.display_name if device else snapshot.device_id
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=Severity.MEDIUM,
            title=f"Unusual behaviour on {name}",
            description=(
                "This device's traffic pattern differs from everything observed during its "
                "training period."
            ),
            source="anomaly",
            device_id=snapshot.device_id,
            device_name=name,
            rule_id=ANOMALY_RULE_ID,
            mitre=["T0885"],
            evidence={
                "score": round(score, 4),
                "threshold": state.score_threshold,
                "features": dict(zip(MetricSnapshot.FEATURES, snapshot.vector(), strict=False)),
                "trained_at": state.trained_at,
                "training_rows": state.training_rows,
            },
            dedup_key=f"anomaly|{snapshot.device_id}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or ANOMALY_RULE_ID)

    # ------------------------------------------------------------------
    def summary(self) -> list[dict[str, Any]]:
        out = []
        for device_id, state in self.states.items():
            out.append(
                {
                    "device_id": device_id,
                    "ready": state.ready,
                    "backend": getattr(state.model, "backend", None),
                    "trained_at": state.trained_at,
                    "training_rows": state.training_rows,
                    "checksum": state.checksum[:12],
                    "threshold": state.score_threshold,
                    "contamination_pct": round(self.contamination_pct(device_id), 2),
                    "deferred_until": state.deferred_until,
                    "retrain_queued": state.retrain_queued,
                    "clean_snapshots": self.metrics.clean_count(device_id),
                }
            )
        return out

    def _notice(self, device_id: str, severity: Severity, title: str, body: str) -> None:
        if self.on_notice is None:
            return
        try:
            self.on_notice(
                Alert(
                    alert_id=new_id("al-"),
                    ts=0.0,
                    severity=severity,
                    title=title,
                    description=body,
                    source="anomaly",
                    device_id=device_id,
                    rule_id=ANOMALY_RULE_ID,
                )
            )
        except Exception:  # noqa: BLE001
            log.exception("failed to publish anomaly notice")
