"""The offline MITRE ATT&CK library and every technique SentryPi maps to."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sentrypi.services.alerts.attack import AttackLibrary
from sentrypi.services.alerts.mitre import MitreMapper
from sentrypi.services.soc.catalog import parse_snort_rules

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "config" / "mitre" / "attack.json.gz"


@pytest.fixture(scope="module")
def library() -> AttackLibrary:
    lib = AttackLibrary.load(LIBRARY)
    assert lib is not None
    return lib


def _used_ids() -> set[str]:
    used: set[str] = set()
    for spec in yaml.safe_load((ROOT / "config" / "static_rules.yaml").read_text())["rules"]:
        used.update(spec.get("mitre") or [])
    for rule in parse_snort_rules(ROOT / "config" / "snort" / "rules" / "sentrypi.rules"):
        used.update(rule.mitre)
    mapping = yaml.safe_load((ROOT / "config" / "mitre_map.yaml").read_text())
    for ids in (mapping.get("suricata_category_map") or {}).values():
        used.update(ids or [])
    from sentrypi.services.soc.catalog import CATEGORY_DEFAULT_MITRE

    for ids in CATEGORY_DEFAULT_MITRE.values():
        used.update(ids)
    return used


def test_library_is_a_full_release(library):
    counts = library.counts()
    assert counts["techniques"] > 700 and counts["tactics"] >= 25
    assert {t["domain"] for t in library.tactics} == {"enterprise", "ics"}
    assert library.version


def test_every_mapped_technique_is_current(library):
    """A technique MITRE revoked or deprecated must be replaced in the rules (see T0839)."""
    used = _used_ids()
    assert used
    stale = sorted(t for t in used if t not in library.techniques)
    assert stale == [], f"not current in ATT&CK {library.version}: {stale}"


def test_technique_detail_and_revoked_ids(library):
    brute = library.technique("T1110")
    assert brute["name"] == "Brute Force" and brute["tactics"] == ["Credential Access"]
    assert brute["mitigations"] and all(m["name"] for m in brute["mitigations"])
    assert brute["url"].startswith("https://attack.mitre.org/techniques/T1110")
    assert library.full_name("T1021.002") == "Remote Services: SMB/Windows Admin Shares"
    old = library.technique("T0839")  # revoked in ATT&CK 20
    assert old["id"] == "T1693.002" and old["requested_id"] == "T0839"
    assert library.technique("T9999") is None


def test_matrix_places_techniques_under_their_tactics(library):
    columns = library.matrix("enterprise", {"T1110": {"hits_7d": 2}, "T1078.001": {"hits_7d": 0}})
    by_tactic = {c["tactic"]: [t["id"] for t in c["techniques"]] for c in columns}
    assert by_tactic["Credential Access"] == ["T1110"]
    assert "T1078.001" in by_tactic["Initial Access"] and "T1078.001" in by_tactic["Persistence"]
    assert [c["tactic"] for c in columns][0] == "Reconnaissance"


def test_mapper_names_come_from_the_library(tmp_path: Path):
    mapper = MitreMapper(ROOT / "config" / "mitre_map.yaml")
    assert mapper.library is not None
    assert mapper.describe(["T1059.004"]) == [
        {"id": "T1059.004", "name": "Command and Scripting Interpreter: Unix Shell", "tactic": "Execution"}
    ]
    assert mapper.describe(["T0839"])[0]["name"] == "Modify Firmware: Module Firmware"
    # Without the library file, the YAML list is the fallback.
    fallback = MitreMapper(ROOT / "config" / "mitre_map.yaml", library=tmp_path / "missing.json.gz")
    assert fallback.library is None and "T1110" in fallback.techniques


def test_missing_or_corrupt_library_is_not_fatal(tmp_path: Path):
    bad = tmp_path / "attack.json.gz"
    bad.write_bytes(b"not gzip")
    assert AttackLibrary.load(bad) is None
