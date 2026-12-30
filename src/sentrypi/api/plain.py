"""Home mode's side of T-UI-02: no rule IDs, technique or CVE numbers, and no raw addresses.

Fields that are technical are left out by ``routes._filter_for_mode``. This is about text:
titles and explanations are written for both modes and can name an address or a number.
"""

from __future__ import annotations

import re
from typing import Any

_MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){4}([0-9A-Fa-f]{2}[:-][0-9A-Fa-f]{2})\b")
_IP = r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.]*\d)(?::\d+)?(?:/\d{1,2})?"
# All eight groups, or a shortened form with "::". A time (12:30:45) is neither.
_IPV6 = (r"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
         r"|(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?)(?![\w:])")
_CODE = r"\b(?:SR-\d{2}|CVE-\d{4}-\d{4,}|T\d{4}(?:\.\d{3})?)\b"
_BRACKETED = re.compile(rf"\s*\((?:{_IP}|{_IPV6}|{_CODE})\)")
_ADDRESS = re.compile(f"{_IP}|{_IPV6}")
_CODES = re.compile(_CODE)


def plain_name(text: str) -> str:
    """A device nobody has named is called by its address; keep only what tells it apart."""
    return _MAC.sub(r"device \1", text)


def plain_text(text: str) -> str:
    """The text without its technical line, addresses and code numbers."""
    lines = [line for line in text.split("\n") if not line.startswith("Technical detail:")]
    text = _BRACKETED.sub("", plain_name("\n".join(lines)))
    return _CODES.sub("a known issue", _ADDRESS.sub("an address", text))


def home_status(full: dict[str, Any]) -> dict[str, Any]:
    """``/status``, ``/diagnostics`` and ``/bridge`` list rule IDs and blocked addresses: only count them."""
    out = dict(full)
    if isinstance(out.get("bridge"), dict):
        out["bridge"] = home_status(out["bridge"])
    if isinstance(out.get("rules"), list):
        out["rules"] = len(out["rules"])
    if isinstance(out.get("rules"), dict):
        out["rules"] = {**out["rules"], "inert": len(out["rules"].get("inert") or ())}
    if isinstance(out.get("detection"), dict):
        out["detection"] = {**out["detection"], "rules_inert": len(out["detection"].get("rules_inert") or ())}
    return out
