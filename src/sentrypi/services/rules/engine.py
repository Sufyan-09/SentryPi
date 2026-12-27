"""M07 — static rules engine (FR-12).

Every rule is data (``config/static_rules.yaml``). This module is the evaluator
and knows nothing about any specific rule: adding a rule is a YAML edit.

Four evaluation kinds, which between them cover every rule in the report:

``metric``    reduce(metric observations in window) COMPARATOR threshold
``event``     count(matching observations in window) COMPARATOR threshold
``baseline``  latest metric COMPARATOR multiplier * median(clean metric over baseline)
``time_box``  a metric/event rule gated to a local-hour range

Three design points the tests depend on:

* **Windows are in memory, baselines are in the database.** A 7-day baseline does not
  belong in a deque; ``baseline_median`` reads the ``clean_training_data`` view, so a
  rule can never learn from a contaminated period.
* **A rule whose data is missing is SKIPPED, loudly.** If the Tor exit list has not
  been pulled, SR-06 reports ``skipped`` rather than silently never firing. A security
  control that is quietly off is worse than one that is visibly off.
* **Evaluation is explicit.** ``evaluate(now)`` is called by the pipeline on a tick, so
  a test can drive time forward without sleeping.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import tzinfo
from pathlib import Path
from typing import Any

import yaml

from sentrypi.clock import local_hour
from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Observation, Severity
from sentrypi.storage.repos import MetricRepo

log = logging.getLogger(__name__)

COMPARATORS: dict[str, Callable[[float, float], bool]] = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "==": lambda a, b: a == b,
}

# How long a device's observation history is kept when no rule needs it.
MAX_WINDOW_S = 86400 * 8
# Hard cap per (rule, device) window. The time horizon alone is not a bound: a
# busy device can emit thousands of observations a second, and an 8-day deque of
# every frame is a slow out-of-memory bug on a 4 GB Pi.
MAX_WINDOW_ITEMS = 20_000
# Match keys answered by the event's kind, the device registry or a blocklist rather
# than by the event's own fields.
_LOOKUP_KEYS = {"kind", "device_trust_in", "device_profile", "dst_ip_in", "dns_name_in"}


@dataclass(slots=True)
class RuleSpec:
    id: str
    name: str
    type: str
    severity: Severity
    description: str = ""
    category: str = ""
    metric: str | None = None
    reduce: str = "sum"
    window_s: int = 3600
    comparator: str = ">"
    threshold: float = 0
    match: dict[str, Any] = field(default_factory=dict)
    distinct_field: str | None = None
    distinct_threshold: float = 0
    # Count per value of this field and compare the largest ("the same address").
    group_by: str | None = None
    multiplier: float = 1.0
    min_absolute: float = 0.0
    min_baseline_samples: int = 5
    baseline_window_s: int = 604800
    hours: tuple[int, ...] = ()
    inner_type: str | None = None
    cooldown_s: int = 900
    scope: str = "device"
    requires: tuple[str, ...] = ()
    mitre: tuple[str, ...] = ()
    # Number of the FYP report's rule this implements; None for SentryPi's own rules.
    report_rule: int | None = None
    # False when a hit is no reason to keep the period out of the anomaly baseline.
    contaminates: bool = True

    @property
    def effective_type(self) -> str:
        return self.inner_type or self.type

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuleSpec:
        if "id" not in data or "severity" not in data:
            raise ValueError(f"rule missing id/severity: {data!r}")
        if data["severity"] not in {s.value for s in Severity}:
            raise ValueError(f"rule {data['id']}: unknown severity {data['severity']!r}")
        comparator = data.get("comparator", ">")
        if comparator not in COMPARATORS:
            raise ValueError(f"rule {data['id']}: unknown comparator {comparator!r}")
        return cls(
            id=data["id"],
            name=data.get("name", data["id"]),
            type=data.get("type", "event"),
            severity=Severity(data["severity"]),
            description=data.get("description", ""),
            category=str(data.get("category", "")),
            metric=data.get("metric"),
            reduce=data.get("reduce", "sum"),
            window_s=int(data.get("window_s", 3600)),
            comparator=comparator,
            threshold=float(data.get("threshold", 0)),
            match=dict(data.get("match", {})),
            distinct_field=data.get("distinct_field"),
            distinct_threshold=float(data.get("distinct_threshold", 0)),
            group_by=data.get("group_by"),
            multiplier=float(data.get("multiplier", 1.0)),
            min_absolute=float(data.get("min_absolute", 0.0)),
            min_baseline_samples=int(data.get("min_baseline_samples", 5)),
            baseline_window_s=int(data.get("baseline_window_s", 604800)),
            hours=tuple(int(h) for h in data.get("hours", ())),
            inner_type=data.get("inner_type"),
            cooldown_s=int(data.get("cooldown_s", 900)),
            scope=data.get("scope", "device"),
            requires=tuple(data.get("requires", ())),
            mitre=tuple(data.get("mitre", ())),
            report_rule=int(data["report_rule"]) if data.get("report_rule") is not None else None,
            contaminates=bool(data.get("contaminates", True)),
        )


def load_rules(path: str | Path) -> list[RuleSpec]:
    with Path(path).open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    specs = [RuleSpec.from_dict(r) for r in data.get("rules", [])]
    if len({s.id for s in specs}) != len(specs):
        raise ValueError("duplicate rule ids in ruleset")
    return specs


class RuleEngine:
    """Sliding-window evaluator over observations."""

    def __init__(
        self,
        specs: Iterable[RuleSpec],
        *,
        metric_repo: MetricRepo | None = None,
        blocklists: dict[str, set[str]] | None = None,
        trust_lookup: Callable[[str], str] | None = None,
        device_name_lookup: Callable[[str], str | None] | None = None,
        profile_lookup: Callable[[str], frozenset[str]] | None = None,
        tz: tzinfo | None = None,
    ) -> None:
        self.specs = list(specs)
        # Zone used by time_box rules; None = the host's local time (appliance default).
        self.tz = tz
        self.metric_repo = metric_repo
        self.blocklists: dict[str, set[str]] = blocklists or {}
        self._blocklist_networks: dict[str, list[Any]] = {}
        for name in self.blocklists:
            self._index_blocklist(name)
        self.trust_lookup = trust_lookup or (lambda device_id: "unknown")
        self.device_name_lookup = device_name_lookup or (lambda device_id: None)
        self.profile_lookup = profile_lookup or (lambda device_id: frozenset())
        # Rules whose condition still holds but whose alert is cooling down, from the
        # last evaluation: no new alert, yet the traffic is still not normal.
        self.ongoing: list[tuple[str, str]] = []

        self._metric_windows: dict[tuple[str, str], deque[tuple[float, float]]] = defaultdict(deque)
        self._event_windows: dict[tuple[str, str], deque[tuple[float, dict[str, Any]]]] = defaultdict(deque)
        self._last_fired: dict[tuple[str, str], float] = {}
        self._missing_warned: set[str] = set()
        self.skipped: dict[str, str] = {}

    # -- data sets ---------------------------------------------------------
    def set_blocklist(self, name: str, values: set[str]) -> None:
        """M15 hands us a freshly pulled list; rules pick it up on the next tick."""
        self.blocklists[name] = values
        self._index_blocklist(name)
        self.skipped.pop(name, None)

    def load_blocklists(self, lists: dict[str, set[str]]) -> None:
        """Install several lists at once, indexing each like ``set_blocklist``.

        Callers used to ``blocklists.update()`` directly, which skipped the CIDR
        index: FireHOL is almost all networks, so SR-07 never matched at runtime.
        """
        for name, values in lists.items():
            self.set_blocklist(name, values)

    def _index_blocklist(self, name: str) -> None:
        """Pre-parse CIDR entries once, so matching is not string comparison.

        SR-07's FireHOL feed is a list of networks; comparing a destination IP
        against "1.2.3.0/24" as text never matched, which left a critical rule
        permanently inert.
        """
        networks: list[Any] = []
        for entry in self.blocklists.get(name, set()):
            if "/" not in entry:
                continue
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                log.warning("ignoring malformed blocklist network %r in %s", entry, name)
        if networks:
            self._blocklist_networks[name] = networks
        else:
            self._blocklist_networks.pop(name, None)

    def _blocklist_match(self, name: str, candidate: Any) -> bool:
        values = self.blocklists.get(name)
        if not values or candidate is None:
            return False
        text = str(candidate)
        if text in values:
            return True
        networks = self._blocklist_networks.get(name)
        if not networks:
            return False
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return False
        return any(address in network for network in networks if network.version == address.version)

    def available_blocklists(self) -> dict[str, int]:
        return {k: len(v) for k, v in self.blocklists.items()}

    # -- ingest ------------------------------------------------------------
    def observe(self, obs: Observation) -> None:
        if obs.kind == "metric":
            if obs.metric:
                metric_window = self._metric_windows[(obs.device_id, obs.metric)]
                metric_window.append((obs.ts, float(obs.value)))
                _trim(metric_window)
            # Metric observations are read from ``_metric_windows`` only. Copying
            # every one of them into an event window was pure memory growth.
            return
        for spec in self.specs:
            if (
                spec.effective_type in {"event", "baseline"}
                and obs.kind in _kinds_for(spec)
                and _fields_match(spec, obs.fields)
            ):
                event_window = self._event_windows[(spec.id, obs.device_id)]
                event_window.append((obs.ts, obs.fields))
                _trim(event_window)
        generic = self._event_windows[(obs.kind, obs.device_id)]
        generic.append((obs.ts, obs.fields))
        _trim(generic)

    def _prune(self, now: float) -> None:
        horizon = now - MAX_WINDOW_S
        for key, window in list(self._metric_windows.items()):
            while window and window[0][0] < horizon:
                window.popleft()
            if not window:
                del self._metric_windows[key]
        for key, event_window in list(self._event_windows.items()):
            while event_window and event_window[0][0] < horizon:
                event_window.popleft()
            if not event_window:
                del self._event_windows[key]

    # -- evaluation --------------------------------------------------------
    def evaluate(self, now: float) -> list[Detection]:
        self._prune(now)
        detections: list[Detection] = []
        self.skipped.clear()
        self.ongoing.clear()
        for spec in self.specs:
            if spec.hours and not self._in_hours(spec, now):
                continue
            try:
                detections.extend(self._evaluate_rule(spec, now))
            except Exception:  # noqa: BLE001 - one broken rule must not stop the others
                log.exception("rule %s raised during evaluation", spec.id)
        return detections

    def _in_hours(self, spec: RuleSpec, now: float) -> bool:
        return local_hour(now, self.tz) in spec.hours

    def _devices_for_metric(self, metric: str) -> list[str]:
        return [dev for (dev, m) in self._metric_windows if m == metric]

    def _evaluate_rule(self, spec: RuleSpec, now: float) -> list[Detection]:
        missing = [name for name in spec.requires if name not in self.blocklists]
        if missing:
            reason = f"data set not loaded: {', '.join(missing)}"
            self.skipped[spec.id] = reason
            if spec.id not in self._missing_warned:
                self._missing_warned.add(spec.id)
                log.warning("rule %s is inert — %s", spec.id, reason)
            return []

        if spec.effective_type == "metric":
            return self._eval_metric(spec, now)
        if spec.effective_type == "event":
            return self._eval_event(spec, now)
        if spec.effective_type == "baseline":
            return self._eval_baseline(spec, now)
        log.warning("rule %s has unsupported type %r", spec.id, spec.type)
        return []

    # -- metric ------------------------------------------------------------
    def _eval_metric(self, spec: RuleSpec, now: float) -> list[Detection]:
        if not spec.metric:
            return []
        out: list[Detection] = []
        for device_id in self._devices_for_metric(spec.metric):
            window = self._metric_windows.get((device_id, spec.metric), deque())
            values = [v for ts, v in window if ts >= now - spec.window_s]
            if not values:
                continue
            total = sum(values) if spec.reduce == "sum" else max(values)
            if COMPARATORS[spec.comparator](total, spec.threshold):
                out.extend(self._fire(spec, device_id, now, total, {"samples": len(values)}))
        return out

    # -- event -------------------------------------------------------------
    def _eval_event(self, spec: RuleSpec, now: float) -> list[Detection]:
        out: list[Detection] = []
        for device_id in self._devices_seen(now):
            window = self._event_windows.get((spec.id, device_id), deque())
            matched = [
                fields for ts, fields in window if ts >= now - spec.window_s and self._matches(spec, device_id, fields)
            ]
            extra: dict[str, Any] = {}
            count = float(len(matched))
            if spec.group_by and matched:
                value, largest = Counter(str(f.get(spec.group_by)) for f in matched).most_common(1)[0]
                count, extra = float(largest), {spec.group_by: value}
            if not COMPARATORS[spec.comparator](count, spec.threshold):
                continue
            if spec.distinct_field:
                distinct = len({str(f.get(spec.distinct_field)) for f in matched if f.get(spec.distinct_field)})
                if not COMPARATORS[spec.comparator](distinct, spec.distinct_threshold):
                    continue
                extra = {**extra, "distinct": distinct, "field": spec.distinct_field}
            out.extend(self._fire(spec, device_id, now, count, {**extra, "matched": len(matched)}))
        return out

    def _devices_seen(self, now: float) -> list[str]:
        devices = {dev for (_, dev) in self._event_windows}
        devices |= {dev for (_, dev) in self._metric_windows}
        if not devices:
            # A device-scoped rule in a quiet network has nothing to look at, which is
            # different from "the network is empty". Fall back to every known device.
            return []
        return list(devices)

    # -- baseline ----------------------------------------------------------
    def _eval_baseline(self, spec: RuleSpec, now: float) -> list[Detection]:
        if not spec.metric or self.metric_repo is None:
            if self.metric_repo is None and spec.id not in self._missing_warned:
                self._missing_warned.add(spec.id)
                self.skipped[spec.id] = "no metric repository available for baseline"
            return []
        out: list[Detection] = []
        for device_id in self._devices_for_metric(spec.metric):
            baseline = self.metric_repo.baseline_median(
                device_id, spec.metric, now - spec.baseline_window_s
            )
            if baseline is None:
                continue
            clean = self.metric_repo.clean_count(device_id)
            if clean < spec.min_baseline_samples:
                continue
            window = self._metric_windows.get((device_id, spec.metric), deque())
            values = [v for ts, v in window if ts >= now - spec.window_s]
            if not values:
                continue
            total = sum(values) if spec.reduce == "sum" else max(values)
            if total < spec.min_absolute:
                continue
            trigger = spec.multiplier * max(baseline, 1.0)
            if COMPARATORS[spec.comparator](total, trigger):
                out.extend(
                    self._fire(
                        spec, device_id, now, total,
                        {"baseline": baseline, "multiplier": spec.multiplier, "trigger": trigger},
                    )
                )
        return out

    # -- matching ----------------------------------------------------------
    def _matches(self, spec: RuleSpec, device_id: str, fields: dict[str, Any]) -> bool:
        """The conditions that need a lookup; ``_fields_match`` ran when the event arrived."""
        for key, expected in spec.match.items():
            if key == "device_trust_in":
                if self.trust_lookup(device_id) not in set(expected):
                    return False
            elif key in {"dst_ip_in", "dns_name_in"}:
                name = str(expected).lstrip("$")
                values = self.blocklists.get(name, set())
                if not values:
                    return False
                field = "dst_ip" if key == "dst_ip_in" else "dns_name"
                candidate = fields.get(field)
                if candidate is None:
                    return False
                if field == "dns_name":
                    candidate = str(candidate).rstrip(".").lower()
                    if not any(candidate == v or candidate.endswith("." + v) for v in values):
                        return False
                elif not self._blocklist_match(name, candidate):
                    return False
        return True

    # -- emission ----------------------------------------------------------
    def _fire(
        self, spec: RuleSpec, device_id: str, now: float, observed: float, extra: dict[str, Any]
    ) -> list[Detection]:
        profile = spec.match.get("device_profile")
        if profile and profile not in self.profile_lookup(device_id):
            return []
        key = (spec.id, device_id)
        last = self._last_fired.get(key)
        if last is not None and (now - last) < spec.cooldown_s:
            if spec.contaminates:
                self.ongoing.append((device_id, spec.id))
            return []
        self._last_fired[key] = now

        name = self.device_name_lookup(device_id) or device_id
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=spec.severity,
            title=f"{spec.name.replace('_', ' ').capitalize()} on {name}",
            description=spec.description,
            source="rules",
            device_id=device_id,
            device_name=name,
            rule_id=spec.id,
            mitre=list(spec.mitre),
            evidence={
                "observed": observed,
                "threshold": spec.threshold,
                "comparator": spec.comparator,
                "window_s": spec.window_s,
                "metric": spec.metric,
                **extra,
            },
            dedup_key=f"rules|{spec.id}|{device_id}",
        )
        return [
            Detection(
                alert=alert, dedup_key=alert.dedup_key or spec.id, contaminates=spec.contaminates
            )
        ]

    # -- introspection -----------------------------------------------------
    def recent_values(self, device_id: str, metric: str, now: float, window_s: int) -> float:
        window = self._metric_windows.get((device_id, metric), deque())
        return sum(v for ts, v in window if ts >= now - window_s)

    def describe(self) -> list[dict[str, Any]]:
        return [
            {
                "id": s.id,
                "name": s.name,
                "severity": s.severity.value,
                "type": s.effective_type,
                "description": s.description,
                "category": s.category,
                "mitre": list(s.mitre),
                "requires": list(s.requires),
                "report_rule": s.report_rule,
                "status": "inert" if s.id in self.skipped else "active",
                "status_detail": self.skipped.get(s.id, ""),
            }
            for s in self.specs
        ]


def _kinds_for(spec: RuleSpec) -> set[str]:
    kind = spec.match.get("kind")
    return {kind} if kind else set()


def _fields_match(spec: RuleSpec, fields: dict[str, Any]) -> bool:
    """The match conditions an event answers on its own, checked before it is kept.

    Filtering here keeps each rule's window to the events it can use, so one busy device
    cannot push a rule's evidence out of a full window.
    """
    for key, expected in spec.match.items():
        if key in _LOOKUP_KEYS:
            continue
        if key == "dport_in":
            if fields.get("dport") not in expected:
                return False
        elif key == "min_label_len":
            if len(str(fields.get("dns_name", "")).split(".")[0]) < int(expected):
                return False
        elif key.startswith("min_"):
            if float(fields.get(key[4:], 0)) < float(expected):
                return False
        elif fields.get(key) != expected:
            return False
    return True


def _trim(window: deque[Any]) -> None:
    """Keep each window bounded even during a sustained packet flood."""
    overflow = len(window) - MAX_WINDOW_ITEMS
    if overflow > 0:
        for _ in range(overflow):
            window.popleft()
