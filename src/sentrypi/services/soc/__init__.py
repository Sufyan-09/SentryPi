"""SOC view support: the detection catalogue and alert statistics."""

from sentrypi.services.soc.catalog import (
    CATEGORIES,
    DetectionCatalog,
    parse_signature_rules,
    parse_snort_rules,
)
from sentrypi.services.soc.stats import SocStats

__all__ = ["CATEGORIES", "DetectionCatalog", "SocStats", "parse_signature_rules", "parse_snort_rules"]
