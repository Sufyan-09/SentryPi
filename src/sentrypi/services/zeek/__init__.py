"""M04 — optional Zeek protocol-level network visibility.

Zeek runs as a separate process writing JSON logs (conn.log, dns.log, http.log,
ssl.log, files.log). SentryPi tails those logs and normalizes them into the
existing AlertPipeline. Zeek is disabled by default.
"""

from sentrypi.services.zeek.adapter import ZeekAdapter, ZeekStatus

__all__ = ["ZeekAdapter", "ZeekStatus"]
