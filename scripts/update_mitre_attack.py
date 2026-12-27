#!/usr/bin/env python3
"""Build SentryPi's offline MITRE ATT&CK library from MITRE's official STIX data.

Downloads the Enterprise and ICS ATT&CK bundles of one release from
github.com/mitre-attack/attack-stix-data, checks each against a pinned SHA-256, and
writes a compact, offline copy to ``config/mitre/attack.json.gz``: tactics in matrix
order, techniques (current only: revoked and deprecated ones are left out) with their
tactics, platforms, a short description and link, the mitigations for each, and the
threat groups known to use each. The appliance never fetches ATT&CK at run time.

Usage:  python scripts/update_mitre_attack.py                      (pinned release)
        python scripts/update_mitre_attack.py --version 21.0 \\
            --sha256 enterprise=<hex> --sha256 ics=<hex>               (a newer one)

A new release needs its hashes: download the two files, review them, and pass
their ``sha256sum``. ``tests/unit/test_mitre_library.py`` then checks that every
technique SentryPi maps to still exists in the new release.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "config" / "mitre" / "attack.json.gz"
BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
VERSION = "20.1"
PINNED = {
    "enterprise": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
    "ics": "3f6448369f9135ade84ff6437479441530d0b262f910dca991879a7146b524ff",
}
SUMMARY_MAX = 600
CITATION = re.compile(r"\(Citation:[^)]*\)")
MARKDOWN_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def fetch(domain: str, version: str, expected: str) -> dict[str, Any]:
    url = f"{BASE}/{domain}-attack/{domain}-attack-{version}.json"
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 - fixed https URL
        data = resp.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise SystemExit(f"{url}: sha256 {digest} does not match the pinned {expected}")
    return json.loads(data)


def mitre_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ("mitre-attack", "mitre-ics-attack") and ref.get("external_id"):
            return str(ref["external_id"])
    return None


def summary(text: str) -> str:
    text = MARKDOWN_LINK.sub(r"\1", CITATION.sub("", text or "")).strip()
    first = text.split("\n\n", 1)[0].strip()
    if len(first) > SUMMARY_MAX:
        first = first[: SUMMARY_MAX].rsplit(" ", 1)[0] + "…"
    return re.sub(r"\s+", " ", first)


def current(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build(domain: str, bundle: dict[str, Any], out: dict[str, Any]) -> None:
    everything = {o["id"]: o for o in bundle["objects"]}
    # Revoked techniques point to their replacement, so an old ID in a rule can be named.
    for rel in bundle["objects"]:
        if rel["type"] == "relationship" and rel["relationship_type"] == "revoked-by":
            old, new = everything.get(rel["source_ref"]), everything.get(rel["target_ref"])
            if old and new and old["type"] == "attack-pattern" and (oid := mitre_id(old)):
                out["revoked"][oid] = mitre_id(new)
    objects = [o for o in bundle["objects"] if current(o)]
    by_ref = {o["id"]: o for o in objects}
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactic_order = []
    for ref in matrix["tactic_refs"]:
        tactic = by_ref[ref]
        short = tactic["x_mitre_shortname"]
        tactic_order.append(short)
        out["tactics"].append({
            "id": mitre_id(tactic), "shortname": short, "name": tactic["name"], "domain": domain,
            "summary": summary(tactic.get("description", "")),
        })
    tactic_names = {t["shortname"]: t["name"] for t in out["tactics"] if t["domain"] == domain}

    techniques: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj["type"] != "attack-pattern":
            continue
        tid = mitre_id(obj)
        if not tid:
            continue
        phases = [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") in ("mitre-attack", "mitre-ics-attack")]
        techniques[obj["id"]] = {
            "id": tid,
            "name": obj["name"],
            "domain": domain,
            "tactics": [tactic_names.get(p, p) for p in sorted(phases, key=lambda p: tactic_order.index(p) if p in tactic_order else 99)],
            "tactic_shortnames": phases,
            "platforms": obj.get("x_mitre_platforms", []),
            "subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "summary": summary(obj.get("description", "")),
            "url": next((r.get("url") for r in obj.get("external_references", []) if r.get("url")), ""),
            "mitigations": [],
            "groups": [],
        }
    for obj in objects:
        if obj["type"] == "course-of-action" and (mid := mitre_id(obj)):
            out["mitigations"].setdefault(mid, {"name": obj["name"], "domain": domain})
        if obj["type"] == "intrusion-set" and (gid := mitre_id(obj)):
            out["groups"].setdefault(gid, {"name": obj["name"]})
    for rel in objects:
        if rel["type"] != "relationship" or rel["target_ref"] not in techniques:
            continue
        source = by_ref.get(rel["source_ref"])
        if source is None:
            continue
        sid = mitre_id(source)
        if rel["relationship_type"] == "mitigates" and source["type"] == "course-of-action" and sid:
            techniques[rel["target_ref"]]["mitigations"].append(sid)
        elif rel["relationship_type"] == "uses" and source["type"] == "intrusion-set" and sid:
            techniques[rel["target_ref"]]["groups"].append(sid)
    for tech in techniques.values():
        tech["mitigations"] = sorted(set(tech["mitigations"]))
        tech["groups"] = sorted(set(tech["groups"]))
        out["techniques"][tech["id"]] = tech


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", default=VERSION)
    parser.add_argument("--sha256", action="append", default=[], metavar="DOMAIN=HEX")
    args = parser.parse_args()
    hashes = dict(PINNED) if args.version == VERSION else {}
    for item in args.sha256:
        domain, _, digest = item.partition("=")
        hashes[domain] = digest.lower()
    if set(hashes) != {"enterprise", "ics"}:
        parser.error("a release other than the pinned one needs --sha256 enterprise=... and ics=...")

    out: dict[str, Any] = {"version": args.version, "source": BASE, "sha256": hashes,
                           "tactics": [], "techniques": {}, "mitigations": {}, "groups": {}, "revoked": {}}
    for domain in ("enterprise", "ics"):
        build(domain, fetch(domain, args.version, hashes[domain]), out)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(out, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    # mtime=0: the same release always produces the same bytes.
    with gzip.GzipFile(OUT, "wb", mtime=0) as fh:
        fh.write(payload)
    print(f"ATT&CK {args.version}: {len(out['techniques'])} techniques, {len(out['tactics'])} tactics, "
          f"{len(out['mitigations'])} mitigations, {len(out['groups'])} groups -> "
          f"{OUT.relative_to(ROOT)} ({OUT.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
