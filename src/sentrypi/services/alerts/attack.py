"""The MITRE ATT&CK knowledge base, offline: Enterprise and ICS techniques, tactics,
mitigations and threat groups.

The data is a compact copy of one official ATT&CK release
(``config/mitre/attack.json.gz``, built by ``scripts/update_mitre_attack.py`` from
MITRE's STIX bundles, each checked against a pinned SHA-256). It is read once at start
and never fetched at run time, so the appliance works offline and sends nothing out.

Revoked techniques are kept as a pointer to their replacement (``canonical``), so an
alert stored with an old ID still resolves to a current technique.
"""

from __future__ import annotations

import gzip
import json
import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

DOMAINS = ("enterprise", "ics")


class AttackLibrary:
    def __init__(self, data: dict[str, Any]) -> None:
        self.version: str = str(data.get("version", ""))
        self.tactics: list[dict[str, Any]] = list(data.get("tactics", []))
        self.techniques: dict[str, dict[str, Any]] = dict(data.get("techniques", {}))
        self.mitigations: dict[str, dict[str, Any]] = dict(data.get("mitigations", {}))
        self.groups: dict[str, dict[str, Any]] = dict(data.get("groups", {}))
        self.revoked: dict[str, str] = dict(data.get("revoked", {}))

    @classmethod
    def load(cls, path: str | Path) -> AttackLibrary | None:
        """The library at ``path``, or None (with a warning) when it is missing or unreadable."""
        try:
            with gzip.open(path, "rt", encoding="utf-8") as fh:
                return cls(json.load(fh))
        except (OSError, ValueError) as exc:
            log.warning("MITRE ATT&CK library not loaded from %s: %s", path, exc)
            return None

    # ------------------------------------------------------------------ lookups
    def canonical(self, tid: str) -> str:
        """The current ID for ``tid``: itself, or what MITRE revoked it in favour of."""
        seen = set()
        while tid in self.revoked and tid not in seen and tid not in self.techniques:
            seen.add(tid)
            tid = self.revoked[tid]
        return tid

    def full_name(self, tid: str) -> str:
        """"Parent: Sub" for a sub-technique, as attack.mitre.org writes it."""
        tech = self.techniques.get(tid)
        if tech is None:
            return ""
        if tech.get("subtechnique") and "." in tid:
            parent = self.techniques.get(tid.split(".", 1)[0])
            if parent:
                return f"{parent['name']}: {tech['name']}"
        return str(tech["name"])

    def technique(self, tid: str) -> dict[str, Any] | None:
        """Everything the SOC shows about one technique, or None when it is unknown."""
        current = self.canonical(tid)
        tech = self.techniques.get(current)
        if tech is None:
            return None
        return {
            "id": current,
            "requested_id": tid if tid != current else None,
            "name": self.full_name(current),
            "domain": tech["domain"],
            "tactics": list(tech.get("tactics", [])),
            "platforms": list(tech.get("platforms", [])),
            "summary": tech.get("summary", ""),
            "url": tech.get("url", ""),
            "subtechnique": bool(tech.get("subtechnique")),
            "mitigations": [
                {"id": mid, "name": self.mitigations.get(mid, {}).get("name", "")}
                for mid in tech.get("mitigations", [])
            ],
            "groups": [
                {"id": gid, "name": self.groups.get(gid, {}).get("name", "")}
                for gid in tech.get("groups", [])
            ],
        }

    def matrix(self, domain: str, techniques: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        """Tactic columns of one matrix holding only the given techniques.

        ``techniques`` maps technique IDs to whatever the caller wants carried along
        (rules that detect it, hit counts). A technique appears under each of its tactics.
        """
        columns = []
        for tactic in (t for t in self.tactics if t["domain"] == domain):
            cells = []
            for tid, extra in techniques.items():
                tech = self.techniques.get(tid)
                if tech and tech["domain"] == domain and tactic["shortname"] in tech.get("tactic_shortnames", []):
                    cells.append({"id": tid, "name": self.full_name(tid), **extra})
            cells.sort(key=lambda c: c["id"])
            columns.append({"tactic": tactic["name"], "tactic_id": tactic["id"],
                            "summary": tactic.get("summary", ""), "techniques": cells})
        return columns

    def counts(self) -> dict[str, int]:
        return {
            "techniques": len(self.techniques),
            "tactics": len(self.tactics),
            "mitigations": len(self.mitigations),
            "groups": len(self.groups),
        }
