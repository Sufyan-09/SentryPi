"""SOC detection catalogue: every rule SentryPi can alert on, in one list.

Two engines produce rule alerts:

* the **static rules** (``config/static_rules.yaml``, evaluated by
  :class:`~sentrypi.services.rules.engine.RuleEngine`): behaviour over time windows,
  such as volume, fan-out, new devices and blocklisted contacts;
* **signatures** (``config/suricata/rules/sentrypi.rules``) on single packets and
  flows, such as exploits, scans, brute force and botnet traffic. Suricata is the
  signature engine; the optional Snort 3 engine runs the same signatures under the
  same SIDs (``config/snort/rules/sentrypi.rules``), so one catalogue serves both.

An IDS alert carries a rule's SID, message and priority but nothing about what kind of
attack it is. Each SentryPi signature is therefore preceded by a
``# @soc category=... mitre=...`` comment, which the engines ignore and this module
reads. The pipeline uses it to give signature alerts their MITRE techniques and
category, and the SOC view uses it to list the rules beside their hit counts.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentrypi.core.models import Severity

log = logging.getLogger(__name__)

# The vocabulary shared by both rule files. An unknown category is a typo, not a new kind.
CATEGORIES: dict[str, str] = {
    "reconnaissance": "Reconnaissance and scanning",
    "brute-force": "Password guessing and default logins",
    "exploitation": "Exploit attempts",
    "malware": "Infected device behaviour",
    "command-and-control": "Contact with attacker infrastructure",
    "exfiltration": "Data leaving the network",
    "lateral-movement": "Spreading inside the network",
    "spoofing": "Impersonation on the local network",
    "new-device": "Unreviewed devices",
    "anomaly": "Unusual activity",
    "availability": "Device availability",
    "denial-of-service": "Denial of service",
    "policy": "Risky configuration",
}

# Snort and Suricata classification text (classification.config / Snort 3's
# default_classifications) -> category. Used for signatures that carry no "# @soc"
# line: the Snort 3 community ruleset, and every Suricata alert.
CLASSIFICATION_CATEGORIES: dict[str, str] = {
    "Not Suspicious Traffic": "anomaly",
    "Unknown Traffic": "anomaly",
    "Potentially Bad Traffic": "anomaly",
    "Attempted Information Leak": "reconnaissance",
    "Information Leak": "reconnaissance",
    "Large Scale Information Leak": "exfiltration",
    "Attempted Denial of Service": "denial-of-service",
    "Denial of Service": "denial-of-service",
    "Detection of a Denial of Service Attack": "denial-of-service",
    "Attempted User Privilege Gain": "exploitation",
    "Unsuccessful User Privilege Gain": "exploitation",
    "Successful User Privilege Gain": "exploitation",
    "Attempted Administrator Privilege Gain": "exploitation",
    "Successful Administrator Privilege Gain": "exploitation",
    "Decode of an RPC Query": "reconnaissance",
    "Executable code was detected": "exploitation",
    "A suspicious string was detected": "anomaly",
    "A suspicious filename was detected": "malware",
    "An attempted login using a suspicious username was detected": "brute-force",
    "A system call was detected": "exploitation",
    "A TCP connection was detected": "anomaly",
    "A Network Trojan was detected": "malware",
    "A client was using an unusual port": "anomaly",
    "Detection of a Network Scan": "reconnaissance",
    "Detection of a non-standard protocol or event": "anomaly",
    "Generic Protocol Command Decode": "anomaly",
    "Access to a potentially vulnerable web application": "exploitation",
    "Web Application Attack": "exploitation",
    "Misc activity": "anomaly",
    "Misc Attack": "exploitation",
    "Generic ICMP event": "anomaly",
    "Inappropriate Content was Detected": "policy",
    "Potential Corporate Privacy Violation": "policy",
    "Attempt to login by a default username and password": "brute-force",
    "Sensitive Data": "policy",
    "Known malicious file or file based exploit": "malware",
    "Known malware command and control traffic": "command-and-control",
    "Known client side exploit attempt": "exploitation",
}

# Zeek notice types (``note``), matched exactly, then by their "Module::" prefix.
ZEEK_NOTE_CATEGORIES: dict[str, str] = {
    "SSH::Password_Guessing": "brute-force",
    "SSH::Login_By_Password_Guesser": "brute-force",
    "FTP::Bruteforcing": "brute-force",
    "HTTP::SQL_Injection_Attacker": "exploitation",
    "HTTP::SQL_Injection_Victim": "exploitation",
    "Software::Vulnerable_Version": "policy",
    "Scan::": "reconnaissance",
    "Traceroute::": "reconnaissance",
    "SSL::": "policy",
    "DNS::": "anomaly",
    "Weird::": "anomaly",
    "CaptureLoss::": "availability",
}

# MITRE technique for a classified signature that has no mapping of its own. Only the
# kinds with one clear technique get one; the rest stay empty rather than guessed.
CATEGORY_DEFAULT_MITRE: dict[str, list[str]] = {
    "reconnaissance": ["T1046"],
    "brute-force": ["T1110"],
    "exploitation": ["T1190"],
    "denial-of-service": ["T0814"],
}

SNORT_PRIORITY_SEVERITY = {1: Severity.CRITICAL, 2: Severity.HIGH, 3: Severity.MEDIUM, 4: Severity.LOW}

_SOC_LINE = re.compile(r"^#\s*@soc\s+(?P<body>.+)$")
_RULE_START = re.compile(r"^(alert|block|drop|reject|log|pass)\s", re.IGNORECASE)
_OPTION = re.compile(r"(?P<key>[a-z_]+)\s*:\s*(?P<value>\"(?:[^\"\\]|\\.)*\"|[^;]*);")


@dataclass(slots=True)
class SignatureRule:
    sid: int
    gid: int
    rev: int
    msg: str
    classtype: str
    priority: int | None
    category: str
    mitre: list[str] = field(default_factory=list)
    header: str = ""

    @property
    def rule_id(self) -> str:
        return f"{self.gid}:{self.sid}"

    @property
    def severity(self) -> Severity:
        return SNORT_PRIORITY_SEVERITY.get(self.priority or 3, Severity.MEDIUM)


def parse_signature_rules(path: str | Path) -> list[SignatureRule]:
    """Read a Suricata or Snort 3 rules file and the ``# @soc`` line above each rule.

    Rules may be on one line (Suricata) or span lines inside their parentheses (Snort 3).

    Raises ``ValueError`` for a rule with no ``@soc`` line, an unknown category, a
    missing or duplicate SID: the catalogue is the SOC's definition of what each
    alert means, so a gap is a build error rather than a quietly unmapped alert.
    """
    text = Path(path).read_text(encoding="utf-8")
    rules: list[SignatureRule] = []
    pending_meta: dict[str, str] | None = None
    buffer: list[str] = []
    seen: set[int] = set()

    def finish(rule_text: str, meta: dict[str, str] | None) -> None:
        if meta is None:
            raise ValueError(f"signature rule has no '# @soc' line above it: {rule_text[:80]!r}")
        header, _, body = rule_text.partition("(")
        options: dict[str, str] = {}
        for match in _OPTION.finditer(body):
            options.setdefault(match["key"], match["value"].strip().strip('"'))
        if "sid" not in options:
            raise ValueError(f"signature rule without sid: {rule_text[:80]!r}")
        sid = int(options["sid"])
        if sid in seen:
            raise ValueError(f"duplicate sid {sid}")
        seen.add(sid)
        category = meta.get("category", "")
        if category not in CATEGORIES:
            raise ValueError(f"sid {sid}: unknown category {category!r}")
        mitre = [m for m in meta.get("mitre", "").split(",") if m]
        priority = int(options["priority"]) if options.get("priority", "").isdigit() else None
        rules.append(
            SignatureRule(
                sid=sid,
                gid=int(options.get("gid", "1") or 1),
                rev=int(options.get("rev", "1") or 1),
                msg=options.get("msg", f"signature {sid}"),
                classtype=options.get("classtype", ""),
                priority=priority,
                category=category,
                mitre=mitre,
                header=" ".join(header.split()),
            )
        )

    depth = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not buffer:
            soc = _SOC_LINE.match(line)
            if soc:
                pending_meta = dict(
                    part.split("=", 1) for part in soc["body"].split() if "=" in part
                )
                continue
            if not line or line.startswith("#"):
                continue
            if not _RULE_START.match(line):
                continue
        buffer.append(line)
        depth += _paren_delta(line)
        if depth <= 0 and "(" in " ".join(buffer):
            finish(" ".join(buffer), pending_meta)
            buffer, pending_meta, depth = [], None, 0
    if buffer:
        raise ValueError(f"unterminated signature rule: {' '.join(buffer)[:80]!r}")
    return rules


def _paren_delta(line: str) -> int:
    """Open minus close parentheses outside quoted strings."""
    delta, quoted, escaped = 0, False, False
    for ch in line:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif not quoted and ch == "(":
            delta += 1
        elif not quoted and ch == ")":
            delta -= 1
    return delta


SIGNATURE_ENGINES = ("suricata", "snort")


class DetectionCatalog:
    """Static rules and SentryPi's signatures, looked up by the alert that names them."""

    def __init__(self, rules_engine: Any, signatures: list[SignatureRule] | None = None,
                 rules_path: Path | None = None) -> None:
        self.rules_engine = rules_engine
        self.rules_path = rules_path or Path("sentrypi.rules")
        self.signatures = list(signatures or [])
        self._by_sid = {r.sid: r for r in self.signatures}

    @classmethod
    def load(cls, rules_engine: Any, signatures_path: str | Path) -> DetectionCatalog:
        path = Path(signatures_path)
        signatures: list[SignatureRule] = []
        if path.exists():
            signatures = parse_signature_rules(path)
        else:  # pragma: no cover - the file ships with the package config
            log.warning("signature file %s not found; SOC catalogue lists static rules only", path)
        return cls(rules_engine, signatures, path)

    def signature(self, rule_id: str | None) -> SignatureRule | None:
        """``rule_id`` as the IDS adapters write it: ``gid:sid``, or a bare SID."""
        if not rule_id:
            return None
        sid_text = str(rule_id).rsplit(":", 1)[-1]
        if not sid_text.isdigit():
            return None
        info = self._by_sid.get(int(sid_text))
        if info is None:
            return None
        if ":" in str(rule_id) and str(rule_id).split(":")[0] != str(info.gid):
            return None
        return info

    def category_for(self, source: str, rule_id: str | None) -> str:
        if source in SIGNATURE_ENGINES:
            info = self.signature(rule_id)
            return info.category if info else ""
        if source == "rules" and rule_id:
            for spec in self.rules_engine.specs:
                if spec.id == rule_id:
                    return str(spec.category)
        return ""

    def classify(self, alert: Any) -> tuple[str, list[str]]:
        """(category, MITRE techniques) for an alert, or ("", []) when nothing is known.

        A SentryPi rule's own metadata wins. Otherwise the signature's classification
        (Suricata ``category``, Snort ``class``) decides, with a default technique only
        where the kind has one clear technique.
        """
        category = self.category_for(alert.source, alert.rule_id)
        mitre = self.mitre_for(alert.source, alert.rule_id)
        if category:
            return category, mitre
        if alert.source in SIGNATURE_ENGINES:
            evidence = alert.evidence or {}
            text = evidence.get("classification") or evidence.get("category") or ""
            category = CLASSIFICATION_CATEGORIES.get(str(text).strip(), "")
        elif alert.source == "zeek":
            note = str((alert.evidence or {}).get("note") or "")
            category = ZEEK_NOTE_CATEGORIES.get(note) or ZEEK_NOTE_CATEGORIES.get(
                note.split("::", 1)[0] + "::" if "::" in note else "", ""
            )
        if category:
            return category, mitre or list(CATEGORY_DEFAULT_MITRE.get(category, []))
        return "", mitre

    def mitre_for(self, source: str, rule_id: str | None) -> list[str]:
        if source in SIGNATURE_ENGINES:
            info = self.signature(rule_id)
            return list(info.mitre) if info else []
        return []

    def describe(self, hits: dict[tuple[str, str], dict[str, Any]], *,
                 engines: dict[str, bool] | None = None) -> list[dict[str, Any]]:
        """Every rule with its hit counts. ``hits`` maps (source, rule_id) to counts.

        ``engines`` says which signature engines are on (``{"suricata": True}``). A
        signature's hits add up both engines, since they run the same rule.
        """
        engines = engines or {}
        on = [name for name in SIGNATURE_ENGINES if engines.get(name)]
        out: list[dict[str, Any]] = []
        for rule in self.rules_engine.describe():
            stats = hits.get(("rules", rule["id"]), {})
            out.append(
                {
                    "engine": "rules",
                    "rule_id": rule["id"],
                    "name": rule["name"].replace("_", " ").capitalize(),
                    "description": rule["description"],
                    "category": rule.get("category", ""),
                    "severity": rule["severity"],
                    "mitre": rule["mitre"],
                    "state": rule["status"],
                    "state_detail": rule["status_detail"],
                    **_hit_fields(stats),
                }
            )
        for sig in self.signatures:
            stats = _sum_hits([hits.get((name, sig.rule_id), {}) for name in SIGNATURE_ENGINES])
            out.append(
                {
                    "engine": "signature",
                    "rule_id": sig.rule_id,
                    "name": sig.msg.removeprefix("SENTRYPI ").strip(),
                    "description": f"Signature {sig.sid} ({sig.classtype or 'unclassified'}): {sig.header}",
                    "category": sig.category,
                    "severity": sig.severity.value,
                    "mitre": list(sig.mitre),
                    "engines": on,
                    "state": "active" if on else "off",
                    "state_detail": "" if on else
                        "No signature engine is enabled (SENTRYPI_SURICATA_ENABLED=1)",
                    **_hit_fields(stats),
                }
            )
        return out


def _sum_hits(parts: list[dict[str, Any]]) -> dict[str, Any]:
    last = [p["last_hit"] for p in parts if p.get("last_hit")]
    return {
        "hits_24h": sum(int(p.get("hits_24h", 0)) for p in parts),
        "hits_7d": sum(int(p.get("hits_7d", 0)) for p in parts),
        "last_hit": max(last) if last else None,
    }


def _hit_fields(stats: dict[str, Any]) -> dict[str, Any]:
    return {
        "hits_24h": int(stats.get("hits_24h", 0)),
        "hits_7d": int(stats.get("hits_7d", 0)),
        "last_hit": stats.get("last_hit"),
    }


# Names from before Suricata became the signature engine.
SnortRuleInfo = SignatureRule
parse_snort_rules = parse_signature_rules
