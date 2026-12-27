"""M09 — MITRE ATT&CK mapping (FR-25 / T-MT-01).

T-MT-01 wants every rule to have a mapping *or an explicit "none"*. This module
enforces that at load time: a rule id that is neither in the map nor in the
``non_technique_signals`` allow-list raises, so a new rule cannot ship without a
deliberate decision about its technique.

OQ-10 lives here. The report's six IDs (T0814/T0830/T0839/T0843/T0871/T0885) are ICS
matrix techniques, and there is no "ATT&CK for IoT" matrix at attack.mitre.org. We
keep the report's IDs and resolve tactic names from the ICS vocabulary so the UI never
displays a bare technique number, and we say so in the README rather than silently
renaming them. ATT&CK 20 revoked T0839 (Module Firmware) in favour of T1693.002, so the
rules now use the new ID; the library resolves the old one for alerts stored before.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sentrypi.services.alerts.attack import AttackLibrary

log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str
    tactic: str

    def to_dict(self) -> dict[str, str]:
        return {"id": self.id, "name": self.name, "tactic": self.tactic}


class MitreMapper:
    """Technique names and tactics, and the Suricata-category and coverage rules.

    Names and tactics come from the offline ATT&CK library
    (``config/mitre/attack.json.gz``, see :mod:`sentrypi.services.alerts.attack`), which
    holds every current Enterprise and ICS technique. ``techniques:`` in
    ``mitre_map.yaml`` is only the fallback for when the library file is missing.
    """

    def __init__(self, path: str | Path, library: AttackLibrary | str | Path | None = "auto") -> None:
        path = Path(path)
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        self.techniques: dict[str, Technique] = {
            tid: Technique(id=tid, name=body.get("name", ""), tactic=body.get("tactic", ""))
            for tid, body in (data.get("techniques") or {}).items()
        }
        if library == "auto":
            library = path.parent / "mitre" / "attack.json.gz"
        if isinstance(library, (str, Path)):
            library = AttackLibrary.load(library) if Path(library).exists() else None
        self.library: AttackLibrary | None = library
        if self.library is not None:
            for tid, tech in self.library.techniques.items():
                tactics = tech.get("tactics") or [""]
                self.techniques[tid] = Technique(id=tid, name=self.library.full_name(tid), tactic=tactics[0])
            # An ID MITRE has since revoked resolves to its replacement's name and tactic.
            for old, new in self.library.revoked.items():
                if old not in self.techniques and new in self.techniques:
                    self.techniques[old] = Technique(id=old, name=self.techniques[new].name,
                                                     tactic=self.techniques[new].tactic)
        self.category_map: dict[str, list[str]] = {
            k: list(v or []) for k, v in (data.get("suricata_category_map") or {}).items()
        }
        self.non_technique: set[str] = set(data.get("non_technique_signals") or [])
        self._default: list[str] = list(data.get("default") or [])

    # ------------------------------------------------------------------
    def coverage_gaps(self, rule_ids: list[str], declared: dict[str, list[str]]) -> list[str]:
        """Rule ids with neither a technique nor an explicit "none" marker."""
        gaps = []
        for rule_id in rule_ids:
            has = bool(declared.get(rule_id))
            exempt = any(_glob_match(rule_id, pattern) for pattern in self.non_technique)
            if not has and not exempt:
                gaps.append(rule_id)
        return gaps

    def verify_coverage(self, rule_ids: list[str], declared: dict[str, list[str]]) -> None:
        gaps = self.coverage_gaps(rule_ids, declared)
        if gaps:
            raise ValueError(
                "T-MT-01: these rules have no MITRE mapping and no explicit 'none' entry: "
                + ", ".join(sorted(gaps))
            )

    # ------------------------------------------------------------------
    def resolve(self, ids: list[str]) -> list[Technique]:
        return [self.techniques[i] for i in ids if i in self.techniques]

    def for_suricata_category(self, category: str | None) -> list[str]:
        if not category:
            return list(self._default)
        return list(self.category_map.get(category, self._default))

    def describe(self, ids: list[str]) -> list[dict[str, str]]:
        """UI payload: technique + tactic, or an empty list meaning 'none published'."""
        return [self.techniques[i].to_dict() for i in ids if i in self.techniques]

    def coverage_report(self, declared: dict[str, list[str]]) -> dict[str, Any]:
        mapped = {rid: [self.techniques[t].to_dict() for t in ids if t in self.techniques]
                  for rid, ids in declared.items()}
        unknown = sorted({t for ids in declared.values() for t in ids if t not in self.techniques})
        return {
            "rules_mapped": sum(1 for ids in declared.values() if ids),
            "rules_total": len(declared),
            "non_technique": sorted(self.non_technique),
            "unknown_ids": unknown,
            "by_rule": mapped,
        }


def _glob_match(value: str, pattern: str) -> bool:
    import fnmatch

    return fnmatch.fnmatchcase(value, pattern)
