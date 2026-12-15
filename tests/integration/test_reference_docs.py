"""The generated API and configuration references must match the code.

If this fails, run ``python scripts/gen_reference_docs.py`` and commit the result.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _generator():
    spec = importlib.util.spec_from_file_location("gen_reference_docs", ROOT / "scripts" / "gen_reference_docs.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_api_reference_is_current():
    gen = _generator()
    assert gen.API_DOC.read_text(encoding="utf-8") == gen.api_reference(), (
        "docs/development/API_REFERENCE.md is stale: run python scripts/gen_reference_docs.py"
    )


def test_configuration_reference_is_current():
    gen = _generator()
    assert gen.CONFIG_DOC.read_text(encoding="utf-8") == gen.configuration_reference(), (
        "docs/development/CONFIGURATION.md is stale: run python scripts/gen_reference_docs.py"
    )


def test_every_route_has_a_description():
    text = (ROOT / "docs" / "development" / "API_REFERENCE.md").read_text(encoding="utf-8")
    empty = [line for line in text.splitlines() if line.startswith("| `") and line.rstrip().endswith("|  |")]
    assert not empty, f"routes without a description: {empty}"
