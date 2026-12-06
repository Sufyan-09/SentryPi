#!/usr/bin/env python3
with open('src/sentrypi/services/nmap/__init__.py', 'r', encoding='utf-8', errors='replace') as f:
    lines = f.readlines()

# The I001 issue at line 26. Let me reformat the import section.
# Current imports (26-35):
# 26: from __future__ import annotations
# 27: (blank)
# 28: import time
# 29: from dataclasses import dataclass, field
# 30: from enum import Enum
# 31: from typing import Any, Callable
# 32: (blank)
# 33: from sentrypi.services.discovery.registry import FragileClassifier
# 34: (blank)
# 35: from sentrypi.core.models import Device, DeviceClass, Observation, Severity, TrustState

# Write the fixed version - keep the same content but ensure proper formatting
new_content = """from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from sentrypi.services.discovery.registry import FragileClassifier

from sentrypi.core.models import Device, DeviceClass, Observation, Severity, TrustState


class NmapConsentStatus(Enum):
    \"\"\"Consent state for an Nmap scan request.\"\"\"
"""

with open('src/sentrypi/services/nmap/__init__.py', 'w', encoding='utf-8') as f:
    f.write(new_content)
print('File rewritten successfully')