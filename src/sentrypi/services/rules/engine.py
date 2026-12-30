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
from bisect import bisect_right
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import tzinfo
from functools import lru_cache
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
# Observations are merged into steps of 1/360 of the rule's window (10 s of an hour), so
# a window covers its full time whatever the packet rate. One entry per packet hit the cap
# above after 30 MB of ordinary downloads, and SR-01 (500 MB an hour) could never fire.
WINDOW_STEPS = 360
# Remembered blocklist answers per list; the same few addresses are asked about every tick.
MAX_REMEMBERED_MATCHES = 50_000
# Destinations listed in an alert's evidence.
MAX_DESTINATIONS = 5
# Observations only ever made for packets the device itself sent.
_OUTBOUND_KINDS = {"external_connection", "external_contact", "port_contact", "udp_large"}
_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
# Match keys answered by the event's kind, the device registry or a blocklist rather
# than by the event's own fields.
_LOOKUP_KEYS = {"kind", "device_trust_in", "device_profile", "dst_ip_in", "dns_name_in"}


@dataclass(slots=True)
class _Sample:
    """One step of a metric window."""

    ts: float
    total: float
    largest: float
    samples: int = 1


@dataclass(slots=True)
class _Event:
    """Identical events within one step of an event window."""

    ts: float
    fields: dict[str, Any]
    count: int


class _EventWindow:
    """Events that match one rule for one device, oldest first."""

    __slots__ = ("events", "step_s", "_recent")

    def __init__(self, window_s: float) -> None:
        self.events: deque[_Event] = deque()
        self.step_s = window_s / WINDOW_STEPS
        self._recent: dict[tuple[Any, ...], _Event] = {}

    def __len__(self) -> int:
        return len(self.events)

    def add(self, obs: Observation) -> None:
        key = (*obs.fields, *obs.fields.values())
        try:
            event = self._recent.get(key)
        except TypeError:  # a field that cannot be compared, such as a list
            self.events.append(_Event(obs.ts, obs.fields, obs.count))
        else:
            if event is not None and 0 <= obs.ts - event.ts < self.step_s:
                event.count += obs.count
                return
            event = _Event(obs.ts, obs.fields, obs.count)
            self.events.append(event)
            self._recent[key] = event
        if len(self.events) > MAX_WINDOW_ITEMS:
            self._drop_oldest()

    def expire(self, before: float) -> None:
        while self.events and self.events[0].ts < before:
            self._drop_oldest()

    def _drop_oldest(self) -> None:
        event = self.events.popleft()
        key = (*event.fields, *event.fields.values())
        try:
            if self._recent.get(key) is event:
                del self._recent[key]
        except TypeError:
            pass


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
    # When none of these fields is true in any matching event, the evidence is weak: the alert
    # gets ``weak_severity`` and ``weak_name``, and does not hold back a later strong one.
    strong_fields: tuple[str, ...] = ()
    weak_severity: Severity | None = None
    weak_name: str = ""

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
            strong_fields=tuple(data.get("strong_fields", ())),
            weak_severity=Severity(data["weak_severity"]) if data.get("weak_severity") else None,
            weak_name=str(data.get("weak_name", "")),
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
        last_alert: Callable[[str, float, float], float | None] | None = None,
    ) -> None:
        self.specs = list(specs)
        # Zone used by time_box rules; None = the host's local time (appliance default).
        self.tz = tz
        # (dedup key, after, until) -> when that alert was last stored in that time. Lets a
        # cooldown outlast a restart; None = only this engine's own memory counts.
        self.last_alert = last_alert
        self.metric_repo = metric_repo
        self.blocklists: dict[str, set[str]] = blocklists or {}
        # Per list and IP version: sorted, non-overlapping (first, last) addresses.
        self._blocklist_ranges: dict[str, dict[int, tuple[list[int], list[int]]]] = {}
        self._remembered: dict[str, dict[str, bool]] = {}
        for name in self.blocklists:
            self._index_blocklist(name)
        self.trust_lookup = trust_lookup or (lambda device_id: "unknown")
        self.device_name_lookup = device_name_lookup or (lambda device_id: None)
        self.profile_lookup = profile_lookup or (lambda device_id: frozenset())
        # Rules whose condition still holds but whose alert is cooling down, from the
        # last evaluation: no new alert, yet the traffic is still not normal.
        self.ongoing: list[tuple[str, str]] = []

        self._metric_windows: dict[tuple[str, str], deque[_Sample]] = defaultdict(deque)
        self._event_windows: dict[tuple[str, str], _EventWindow] = {}
        self._last_seen: dict[str, float] = {}
        self._specs_by_kind: dict[str, list[RuleSpec]] = defaultdict(list)
        self._event_keep_s = {spec.id: spec.window_s for spec in self.specs}
        metric_windows: dict[str, list[int]] = defaultdict(list)
        for spec in self.specs:
            if spec.effective_type in {"event", "baseline"} and spec.match.get("kind"):
                self._specs_by_kind[spec.match["kind"]].append(spec)
            if spec.effective_type in {"metric", "baseline"} and spec.metric:
                metric_windows[spec.metric].append(spec.window_s)
        # A metric's window serves every rule that reads it: kept for the longest, in
        # steps fine enough for the shortest.
        self._metric_keep_s = {metric: max(sizes) for metric, sizes in metric_windows.items()}
        self._metric_step_s = {metric: min(sizes) / WINDOW_STEPS for metric, sizes in metric_windows.items()}
        self._last_fired: dict[str, float] = {}
        self._missing_warned: set[str] = set()
        # Events left out per rule, because they do not say which address they are about.
        self.incomplete: Counter[str] = Counter()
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
        self._remembered.pop(name, None)
        networks: dict[int, list[Any]] = {4: [], 6: []}
        for entry in self.blocklists.get(name, set()):
            if "/" not in entry:
                continue
            try:
                network = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                log.warning("ignoring malformed blocklist network %r in %s", entry, name)
            else:
                networks[network.version].append(network)
        ranges: dict[int, tuple[list[int], list[int]]] = {}
        for version, members in networks.items():
            merged = list(ipaddress.collapse_addresses(members))
            if merged:
                ranges[version] = (
                    [int(n.network_address) for n in merged],
                    [int(n.broadcast_address) for n in merged],
                )
        self._blocklist_ranges[name] = ranges

    def _blocklist_match(self, name: str, candidate: Any, *, domain: bool = False) -> bool:
        if not self.blocklists.get(name) or candidate is None:
            return False
        text = str(candidate)
        remembered = self._remembered.setdefault(name, {})
        answer = remembered.get(text)
        if answer is None:
            if len(remembered) >= MAX_REMEMBERED_MATCHES:
                remembered.clear()
            answer = self._domain_listed(name, text) if domain else self._address_listed(name, text)
            remembered[text] = answer
        return answer

    def _domain_listed(self, name: str, text: str) -> bool:
        """The name or any parent domain is on the list."""
        labels = text.rstrip(".").lower().split(".")
        values = self.blocklists[name]
        return any(".".join(labels[i:]) in values for i in range(len(labels)))

    def _address_listed(self, name: str, text: str) -> bool:
        if text in self.blocklists[name]:
            return True
        ranges = self._blocklist_ranges.get(name)
        if not ranges:
            return False
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            return False
        first, last = ranges.get(address.version, ([], []))
        at = bisect_right(first, int(address)) - 1
        return at >= 0 and int(address) <= last[at]

    def available_blocklists(self) -> dict[str, int]:
        return {k: len(v) for k, v in self.blocklists.items()}

    # -- ingest ------------------------------------------------------------
    def observe(self, obs: Observation) -> None:
        self._last_seen[obs.device_id] = max(obs.ts, self._last_seen.get(obs.device_id, obs.ts))
        if obs.kind == "metric":
            # Read from ``_metric_windows`` only; copying every sample into an event
            # window was pure memory growth.
            if obs.metric:
                self._add_sample(obs.device_id, obs.metric, obs.ts, float(obs.value))
            return
        for spec in self._specs_by_kind.get(obs.kind, ()):
            if _fields_match(spec, obs.fields):
                unusable = _unusable_field(spec, obs.fields)
                if unusable is not None:
                    if not self.incomplete[spec.id]:
                        log.warning("rule %s: left out an event without a valid %s", spec.id, unusable)
                    self.incomplete[spec.id] += obs.count
                    continue
                key = (spec.id, obs.device_id)
                window = self._event_windows.get(key)
                if window is None:
                    window = self._event_windows[key] = _EventWindow(spec.window_s)
                window.add(obs)

    def _add_sample(self, device_id: str, metric: str, ts: float, value: float) -> None:
        window = self._metric_windows[(device_id, metric)]
        if window and 0 <= ts - window[-1].ts < self._metric_step_s.get(metric, 1.0):
            step = window[-1]
            step.total += value
            step.largest = max(step.largest, value)
            step.samples += 1
            return
        window.append(_Sample(ts, value, value))
        if len(window) > MAX_WINDOW_ITEMS:
            window.popleft()

    def forget_windows(self) -> None:
        """Start counting again, after the clock went back.

        What was counted lies in the future now. Kept, it would be added to what comes next
        and overstate every hourly count, and a cooldown would last until the clock is there
        again. ``AlertRepo.insert`` still stops the same alert from being stored twice.
        """
        self._metric_windows.clear()
        self._event_windows.clear()
        self._last_seen.clear()
        self._last_fired.clear()
        self.ongoing.clear()

    def _prune(self, now: float) -> None:
        """Forget what no rule can use any more, so ``evaluate`` only walks live entries."""
        for key, window in list(self._metric_windows.items()):
            before = now - self._metric_keep_s.get(key[1], MAX_WINDOW_S)
            while window and window[0].ts < before:
                window.popleft()
            if not window:
                del self._metric_windows[key]
        for spec_id, device_id in list(self._event_windows):
            event_window = self._event_windows[(spec_id, device_id)]
            event_window.expire(now - self._event_keep_s[spec_id])
            if not event_window:
                del self._event_windows[(spec_id, device_id)]
        for device_id, ts in list(self._last_seen.items()):
            if ts < now - MAX_WINDOW_S:
                del self._last_seen[device_id]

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
            total, samples = self._reduce(spec, device_id, now)
            if not samples:
                continue
            if COMPARATORS[spec.comparator](total, spec.threshold):
                out.extend(self._fire(spec, device_id, now, total, {"samples": samples}))
        return out

    def _reduce(self, spec: RuleSpec, device_id: str, now: float) -> tuple[float, int]:
        """The metric over the rule's window, and how many samples it is made of."""
        window = self._metric_windows.get((device_id, spec.metric or ""), ())
        steps = [step for step in window if step.ts >= now - spec.window_s]
        if not steps:
            return 0.0, 0
        total = sum(s.total for s in steps) if spec.reduce == "sum" else max(s.largest for s in steps)
        return total, sum(s.samples for s in steps)

    # -- event -------------------------------------------------------------
    def _eval_event(self, spec: RuleSpec, now: float) -> list[Detection]:
        out: list[Detection] = []
        for device_id in list(self._last_seen):
            window = self._event_windows.get((spec.id, device_id))
            matched = self._matching(spec, device_id, window, now) if window is not None else []
            extra: dict[str, Any] = {}
            total = sum(event.count for event in matched)
            count = float(total)
            if spec.group_by and matched:
                groups: Counter[str] = Counter()
                for event in matched:
                    group = _group_value(spec.group_by, event.fields)
                    if group is not None:  # always, since ``observe`` checked
                        groups[group] += event.count
                value, largest = groups.most_common(1)[0]
                count, extra = float(largest), {spec.group_by: value}
            if not COMPARATORS[spec.comparator](count, spec.threshold):
                continue
            if spec.distinct_field:
                values = {_distinct_value(spec.distinct_field, event.fields) for event in matched}
                distinct = len(values - {None})
                if not COMPARATORS[spec.comparator](distinct, spec.distinct_threshold):
                    continue
                extra = {**extra, "distinct": distinct, "field": spec.distinct_field}
            destinations = _top_destinations(matched)
            if destinations:
                extra = {**extra, "destinations": destinations}
            if spec.match.get("kind") in _OUTBOUND_KINDS:
                extra = {**extra, "direction": "outbound"}
            weak = False
            if spec.strong_fields:
                strong = [e for e in matched if any(e.fields.get(name) for name in spec.strong_fields)]
                weak = spec.weak_severity is not None and not strong
                shown = (strong or matched)[-1].fields
                extra = {**extra, **shown, "evidence_strength": "weak" if weak else "strong"}
            out.extend(self._fire(spec, device_id, now, count, {**extra, "matched": total}, weak=weak))
        return out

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
            total, samples = self._reduce(spec, device_id, now)
            if not samples:
                continue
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
    def _matching(
        self, spec: RuleSpec, device_id: str, window: _EventWindow, now: float
    ) -> list[_Event]:
        """The window's events that also meet the conditions needing a lookup.

        ``_fields_match`` ran when each event arrived. Trust and blocklists can change
        afterwards, so they are checked here, trust once per device.
        """
        trusted = spec.match.get("device_trust_in")
        if trusted is not None and self.trust_lookup(device_id) not in set(trusted):
            return []
        events = [event for event in window.events if event.ts >= now - spec.window_s]
        for key, field_name in (("dst_ip_in", "dst_ip"), ("dns_name_in", "dns_name")):
            if key in spec.match:
                name = str(spec.match[key]).lstrip("$")
                events = [
                    event for event in events
                    if self._blocklist_match(name, event.fields.get(field_name), domain=key == "dns_name_in")
                ]
        return events

    # -- emission ----------------------------------------------------------
    def _fire(
        self, spec: RuleSpec, device_id: str, now: float, observed: float, extra: dict[str, Any],
        *, weak: bool = False,
    ) -> list[Detection]:
        profile = spec.match.get("device_profile")
        if profile and profile not in self.profile_lookup(device_id):
            return []
        dedup_key = f"rules|{spec.id}|{device_id}"
        last = self._last_alert_at(spec, dedup_key, now)
        if weak and (last is None or now - last >= spec.cooldown_s):
            # A strong alert silences weak ones after it, never the other way round.
            dedup_key += "|weak"
            last = self._last_alert_at(spec, dedup_key, now)
        if last is not None and (now - last) < spec.cooldown_s:
            if spec.contaminates:
                self.ongoing.append((device_id, spec.id))
            return []
        self._last_fired[dedup_key] = now

        name = self.device_name_lookup(device_id) or device_id
        alert = Alert(
            alert_id=new_id("al-"),
            ts=now,
            severity=spec.weak_severity if weak and spec.weak_severity is not None else spec.severity,
            title=f"{(weak and spec.weak_name or spec.name).replace('_', ' ').capitalize()} on {name}",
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
            dedup_key=dedup_key,
        )
        return [
            Detection(
                alert=alert, dedup_key=alert.dedup_key or spec.id, contaminates=spec.contaminates,
                cooldown_s=spec.cooldown_s,
            )
        ]

    def _last_alert_at(self, spec: RuleSpec, dedup_key: str, now: float) -> float | None:
        last = self._last_fired.get(dedup_key)
        if last is None:
            last = self._remembered_alert(spec, dedup_key, now)
            if last is not None:
                self._last_fired[dedup_key] = last
        return last

    def _remembered_alert(self, spec: RuleSpec, dedup_key: str, now: float) -> float | None:
        """When the rule last alerted before this engine started, if that is still cooling down.

        Asked when the rule is about to fire, not at start: a machine without a battery-backed
        clock can start with a wrong time. An alert from the future says nothing about now, and
        neither does a database that cannot answer; the rule then fires, because an alert too
        many is better than one too few.
        """
        if self.last_alert is None:
            return None
        try:
            last = self.last_alert(dedup_key, now - spec.cooldown_s - 1, now)
        except Exception:  # noqa: BLE001
            log.exception("cannot look up the last alert of rule %s", spec.id)
            return None
        # The engine's own comparison, so that rounding cannot tell the two apart.
        return last if last is not None and 0 <= now - last < spec.cooldown_s else None

    # -- introspection -----------------------------------------------------
    def recent_values(self, device_id: str, metric: str, now: float, window_s: int) -> float:
        window = self._metric_windows.get((device_id, metric), ())
        return sum(step.total for step in window if step.ts >= now - window_s)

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


def _top_destinations(events: Iterable[_Event]) -> list[dict[str, Any]]:
    """Where the matched traffic went, most first, so an alert shows what to look into."""
    counts: Counter[tuple[str, Any]] = Counter()
    for event in events:
        if event.fields.get("dst_ip"):
            counts[(str(event.fields["dst_ip"]), event.fields.get("dport"))] += event.count
    return [{"dst_ip": ip, "dst_port": port, "count": n}
            for (ip, port), n in counts.most_common(MAX_DESTINATIONS)]


def _unusable_field(spec: RuleSpec, fields: dict[str, Any]) -> str | None:
    """The field that a rule about addresses needs and this event does not have, or None."""
    if spec.group_by and _group_value(spec.group_by, fields) is None:
        return spec.group_by
    name = spec.distinct_field
    if name and name.endswith("_ip") and _distinct_value(name, fields) is None:
        return name
    return None


def _distinct_value(name: str, fields: dict[str, Any]) -> str | None:
    """What an event adds to a count of *different* values, or None when it does not say.

    A sweep or a flood (SR-09, SR-28) can be aimed at any address, multicast and broadcast
    included, so every well-formed one counts. Only 0.0.0.0 and ``::`` mean "no address".
    ``_group_value`` is stricter, because it speaks of one machine.
    """
    value = fields.get(name)
    if not value:
        return None
    if not name.endswith("_ip"):
        return str(value)
    address = _parse_address(value) if isinstance(value, str) else None
    return None if address is None or address.is_unspecified else str(address)


def _group_value(name: str, fields: dict[str, Any]) -> str | None:
    """What an event is grouped by, or None when it does not say.

    Events that all lack the value have nothing in common: counted as one group, they read
    as hundreds of connections to "the same address". An address must be one that a single
    machine can have, and different spellings of it are one group.
    """
    value = fields.get(name)
    if value is None or value == "":
        return None
    if not name.endswith("_ip"):
        return str(value)
    address = _parse_address(value) if isinstance(value, str) else None
    if (address is None or address.is_unspecified or address.is_multicast or address.is_loopback
            or address == _LIMITED_BROADCAST):
        return None
    return str(address)


@lru_cache(maxsize=65536)
def _parse_address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address, one form for every spelling of it, or None when it is not one."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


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

