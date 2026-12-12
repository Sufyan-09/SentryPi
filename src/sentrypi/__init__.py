"""SentryPi — Home Network Security Operations Center (NOC).

Local-first home network security appliance. Nothing here leaves the LAN except
pull-only threat feeds and push notifications.
"""

# Single source of truth for the version: pyproject.toml reads it (dynamic), the
# release workflow checks the tag against it, and the OTA updater compares with it.
# Semantic Versioning; see docs/releases/RELEASING.md.
__version__ = "0.2.0"
