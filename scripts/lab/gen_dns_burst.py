#!/usr/bin/env python3
"""SentryPi lab — generate DNS burst traffic inside the lab namespace.

Sends a burst of DNS queries from the namespace to an upstream resolver to
exercise capture/detection on the lab bridge. Useful for testing that the
SentryPi capture path sees frames and produces the expected metrics/alerts.

Usage:
    sudo ip netns exec sentrypi-lab python3 scripts/lab/gen_dns_burst.py \
        --count 200 --interval 0.05 --resolver 10.100.1.53

Requires: scapy (optional) or just python3 stdlib (uses raw UDP sockets).
"""

from __future__ import annotations

import argparse
import random
import socket
import sys
import time
from typing import Any

DOMAINS = [
    "example.com",
    "example.org",
    "example.net",
    "wikipedia.org",
    "github.com",
    "microsoft.com",
    "apple.com",
    "google.com",
    "amazon.com",
    "netflix.com",
]


def build_dns_query(domain: str) -> bytes:
    """Build a minimal DNS A-query packet."""
    txid = random.randint(0, 65535)
    header = txid.to_bytes(2, "big") + b"\x01\x00"  # standard query
    header += b"\x00\x01"  # QDCOUNT = 1
    header += b"\x00\x00"  # ANCOUNT = 0
    header += b"\x00\x00"  # NSCOUNT = 0
    header += b"\x00\x00"  # ARCOUNT = 0
    qname = b""
    for label in domain.split("."):
        qname += bytes([len(label)]) + label.encode("ascii")
    qname += b"\x00"
    qtype = b"\x00\x01"  # A
    qclass = b"\x00\x01"  # IN
    return header + qname + qtype + qclass


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate DNS burst traffic in the lab namespace")
    parser.add_argument("--count", type=int, default=100, help="number of DNS queries to send")
    parser.add_argument(
        "--interval", type=float, default=0.05, help="seconds between queries"
    )
    parser.add_argument(
        "--resolver", default="10.100.1.53", help="destination IP for DNS queries"
    )
    parser.add_argument(
        "--port", type=int, default=53, help="destination port for DNS queries"
    )
    args = parser.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sent = 0
    for i in range(args.count):
        domain = DOMAINS[i % len(DOMAINS)]
        pkt = build_dns_query(domain)
        try:
            sock.sendto(pkt, (args.resolver, args.port))
            sent += 1
        except OSError as exc:
            print(f"send failed for {domain}: {exc}", file=sys.stderr)
        time.sleep(args.interval)
    sock.close()
    print(f"sent {sent} DNS queries to {args.resolver}:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
