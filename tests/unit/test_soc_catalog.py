"""SOC detection catalogue: the Snort rule file, the static rules and their metadata."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.services.alerts.mitre import MitreMapper
from sentrypi.services.alerts.pipeline import AlertPipeline
from sentrypi.services.rules.engine import RuleEngine, load_rules
from sentrypi.services.soc.catalog import (
    CATEGORIES,
    DetectionCatalog,
    parse_signature_rules,
    parse_snort_rules,
)

ROOT = Path(__file__).resolve().parents[2]
SNORT_RULES = ROOT / "config" / "snort" / "rules" / "sentrypi.rules"


@pytest.fixture(scope="module")
def snort_rules():
    return parse_snort_rules(SNORT_RULES)


@pytest.fixture(scope="module")
def engine():
    return RuleEngine(load_rules(ROOT / "config" / "static_rules.yaml"))


def test_every_snort_rule_is_catalogued(snort_rules):
    rule_count = sum(
        1 for line in SNORT_RULES.read_text().splitlines() if line.startswith(("alert ", "drop ", "block "))
    )
    assert len(snort_rules) == rule_count >= 20
    sids = [r.sid for r in snort_rules]
    assert len(set(sids)) == len(sids)
    assert all(1_000_000 < sid < 2_000_000 for sid in sids), "local rules use SIDs 1000001 and up"
    for rule in snort_rules:
        assert rule.msg.startswith("SENTRYPI "), rule.sid
        assert rule.priority in (1, 2, 3, 4), f"sid {rule.sid} must set its priority"
        assert rule.mitre, f"sid {rule.sid} has no MITRE technique"


def test_every_mitre_id_is_known(snort_rules):
    mitre = MitreMapper(ROOT / "config" / "mitre_map.yaml")
    unknown = {t for r in snort_rules for t in r.mitre if t not in mitre.techniques}
    assert not unknown, f"add these to config/mitre_map.yaml: {sorted(unknown)}"


def test_every_static_rule_has_a_known_category(engine):
    for spec in engine.specs:
        assert spec.category in CATEGORIES, f"{spec.id}: {spec.category!r}"


def test_a_rule_without_soc_line_is_refused(tmp_path):
    bad = tmp_path / "bad.rules"
    bad.write_text('alert tcp any any -> any 23 ( msg:"x"; sid:1000999; )\n')
    with pytest.raises(ValueError, match="@soc"):
        parse_snort_rules(bad)


def test_unknown_category_and_duplicate_sid_are_refused(tmp_path):
    bad = tmp_path / "bad.rules"
    bad.write_text('# @soc category=nonsense mitre=T1046\nalert tcp any any -> any 23 ( msg:"x"; sid:1000999; )\n')
    with pytest.raises(ValueError, match="category"):
        parse_snort_rules(bad)
    dup = tmp_path / "dup.rules"
    rule = '# @soc category=policy mitre=T0869\nalert tcp any any -> any 23 ( msg:"x"; sid:1000999; )\n'
    dup.write_text(rule + rule)
    with pytest.raises(ValueError, match="duplicate"):
        parse_snort_rules(dup)


def test_multiline_rule_with_parentheses_in_content(tmp_path):
    path = tmp_path / "ok.rules"
    path.write_text(
        '# @soc category=exploitation mitre=T1190\n'
        'alert tcp any any -> any 80 (\n'
        '    msg:"SENTRYPI Shellshock (test)"; content:"() {";\n'
        '    priority:1; sid:1000500; rev:3; )\n'
    )
    (rule,) = parse_snort_rules(path)
    assert rule.sid == 1000500
    assert rule.rev == 3
    assert rule.msg == "SENTRYPI Shellshock (test)"
    assert rule.severity is Severity.CRITICAL
    assert rule.rule_id == "1:1000500"


def test_lookup_by_adapter_rule_id(engine, snort_rules):
    catalog = DetectionCatalog(engine, snort_rules)
    assert catalog.signature("1:1000001").sid == 1000001
    assert catalog.signature("1000030").category == "exploitation"
    assert catalog.signature("3:1000001") is None  # another generator's SID space
    assert catalog.signature("1:42") is None
    assert catalog.category_for("rules", "SR-09") == "reconnaissance"
    assert catalog.mitre_for("snort", "1:1000030") == ["T1190"]
    assert catalog.mitre_for("suricata", "1:1000030") == ["T1190"]


def test_describe_lists_both_engines_with_hits(engine, snort_rules):
    catalog = DetectionCatalog(engine, snort_rules)
    rows = catalog.describe(
        {("snort", "1:1000005"): {"hits_24h": 2, "hits_7d": 5, "last_hit": 10.0},
         ("suricata", "1:1000005"): {"hits_24h": 1, "hits_7d": 1, "last_hit": 20.0}},
    )
    assert len(rows) == len(engine.specs) + len(snort_rules)
    backdoor = next(r for r in rows if r["rule_id"] == "1:1000005")
    assert backdoor["engine"] == "signature"
    assert backdoor["hits_24h"] == 3 and backdoor["hits_7d"] == 6 and backdoor["last_hit"] == 20.0
    assert backdoor["state"] == "off"
    on = catalog.describe({}, engines={"suricata": True})
    assert next(r for r in on if r["rule_id"] == "1:1000005")["engines"] == ["suricata"]
    assert backdoor["severity"] == "critical"
    sr = next(r for r in rows if r["rule_id"] == "SR-07")
    assert sr["category"] == "command-and-control"
    assert sr["hits_24h"] == 0


class _Repo:
    def __init__(self) -> None:
        self.rows: list[Alert] = []

    def insert(self, alert, cooldown_s=0):
        self.rows.append(alert)
        return True


class _Bus:
    def publish(self, *_a, **_k):
        return None


def test_pipeline_gives_snort_alerts_mitre_and_category(engine, snort_rules):
    repo = _Repo()
    pipeline = AlertPipeline(
        alerts=repo, devices=None, bus=_Bus(),  # type: ignore[arg-type]
        mitre=MitreMapper(ROOT / "config" / "mitre_map.yaml"),
        catalog=DetectionCatalog(engine, snort_rules),
    )
    alert = Alert(
        alert_id="al-1", ts=1.0, severity=Severity.CRITICAL, title="SENTRYPI Log4Shell",
        source="snort", rule_id="1:1000030", device_id=None, device_name="cam",
    )
    pipeline.submit(Detection(alert=alert, dedup_key="k"), now=1.0)
    stored = repo.rows[0]
    assert stored.mitre == ["T1190"]
    assert stored.evidence["soc_category"] == "exploitation"


# --------------------------------------------------------------------------- classify
def _alert(source, rule_id=None, **evidence):
    return Alert(alert_id="al-x", ts=0.0, severity=Severity.HIGH, title="t", source=source,
                 rule_id=rule_id, evidence=evidence)


def test_classify_prefers_sentrypi_metadata(engine, snort_rules):
    catalog = DetectionCatalog(engine, snort_rules)
    category, mitre = catalog.classify(_alert("snort", "1:1000030", classification="Attempted Administrator Privilege Gain"))
    assert category == "exploitation" and "T1190" in mitre


def test_classify_community_rule_by_classtype(engine, snort_rules):
    catalog = DetectionCatalog(engine, snort_rules)
    category, mitre = catalog.classify(_alert("snort", "1:2023", classification="Attempted Denial of Service"))
    assert category == "denial-of-service" and mitre == ["T0814"]
    category, mitre = catalog.classify(_alert("snort", "1:2024", classification="Something Snort never says"))
    assert (category, mitre) == ("", [])


def test_classify_suricata_and_zeek(engine, snort_rules):
    catalog = DetectionCatalog(engine, snort_rules)
    assert catalog.classify(_alert("suricata", "2:1", category="Detection of a Network Scan"))[0] == "reconnaissance"
    assert catalog.classify(_alert("zeek", None, note="SSH::Password_Guessing")) == ("brute-force", ["T1110"])
    for category, _mitre in [catalog.classify(_alert("zeek", None, note="Scan::Port_Scan"))]:
        assert category in CATEGORIES


SURICATA_RULES = ROOT / "config" / "suricata" / "rules" / "sentrypi.rules"


def test_suricata_and_snort_files_hold_the_same_signatures(snort_rules):
    """Suricata is the signature engine; the optional Snort file must say the same thing."""
    suricata = {r.sid: r for r in parse_signature_rules(SURICATA_RULES)}
    snort = {r.sid: r for r in snort_rules}
    assert set(suricata) == set(snort)
    for sid, rule in suricata.items():
        other = snort[sid]
        assert (rule.msg, rule.rev, rule.priority, rule.classtype, rule.category, rule.mitre) == (
            other.msg, other.rev, other.priority, other.classtype, other.category, other.mitre), sid
