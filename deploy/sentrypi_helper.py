#!/usr/bin/env python3
"""sentrypi-helper — the only root process in the appliance (D-04).

The web application runs as the unprivileged ``sentrypi`` user and never executes
``ip``/``nft`` itself. It writes one line of JSON to a Unix socket::

    {"verb": "nft.block_mac", "params": {"mac": "AA:BB:CC:DD:EE:FF"}}\\n

and reads one line back::

    {"ok": true, "result": {...}}\\n

The helper is deliberately tiny and boring:

* **A fixed allow-list of verbs.** Anything else is refused before any command runs,
  so a compromised web process cannot grow a new capability by inventing a verb.
* **No shell, ever.** Every command is an argv list; request values are re-validated
  here (MAC/IP/domain/interface syntax) even though the client already validated
  them. Defence in depth, because this side is the side with root.
* **One request per connection, bounded in size.** No session, no state, nothing to
  spoof.
* **Optional SO_PEERCRED check.** On Linux the connecting uid can be pinned to the
  ``sentrypi`` user, so even a misconfigured socket mode cannot grant access to
  anyone else.

``--dry-run`` logs commands instead of executing them; that is what the unit tests
use to exercise the full protocol on a laptop with no nftables.

Interface: deploy/systemd/sentrypi-helper.service. Protocol twin:
``sentrypi.hal.real.drivers.PrivilegedHelperClient`` (keep the verb sets in sync —
``tests/unit/test_helper.py`` asserts it).
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

try:
    import pwd
except ImportError:  # Windows has no pwd; --peer-uid takes a numeric uid there
    pwd = None  # type: ignore[assignment]

log = logging.getLogger("sentrypi.helper")

MAX_REQUEST_BYTES = 64 * 1024
READ_TIMEOUT_S = 10.0
COMMAND_TIMEOUT_S = 30.0

IFACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,14}$")
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

NFT_TABLE_BRIDGE = "bridge"
NFT_TABLE_BRIDGE_NAME = "sentrypi_pre"
NFT_SET_MACS = "blocked_macs"
NFT_TABLE_INET = "inet"
NFT_TABLE_INET_NAME = "sentrypi_fw"
NFT_SET_IPS = "blocked_ips"
NFT_SET_RATE = "rate_limited_ips"


class HelperError(Exception):
    """Raised for any refusal; the message goes back to the client verbatim."""


# ---------------------------------------------------------------------------
# argument validation (the client validates too — this side must not trust it)
# ---------------------------------------------------------------------------
def want_iface(value: Any, name: str) -> str:
    text = str(value or "")
    if not IFACE_RE.match(text):
        raise HelperError(f"invalid interface name for {name}: {text!r}")
    return text


def want_mac(value: Any) -> str:
    text = str(value or "").strip()
    if not MAC_RE.match(text):
        raise HelperError(f"invalid MAC address: {text!r}")
    return text.upper()


def want_ip(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError as exc:
        raise HelperError(f"invalid IP address: {value!r}") from exc


def want_domain(value: Any) -> str:
    text = str(value or "").strip().lower().rstrip(".")
    if len(text) > 253 or not DOMAIN_RE.match(text):
        raise HelperError(f"invalid domain: {text!r}")
    return text


def want_int(value: Any, lo: int, hi: int, name: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise HelperError(f"{name} must be an integer") from exc
    if not lo <= number <= hi:
        raise HelperError(f"{name} must be between {lo} and {hi}")
    return number


# ---------------------------------------------------------------------------
# command execution
# ---------------------------------------------------------------------------
class Runner:
    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self.executed: list[list[str]] = []

    def run(self, *argv: str) -> str:
        self.executed.append(list(argv))
        if self.dry_run:
            log.info("dry-run: %s", " ".join(argv))
            return ""
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, never a shell
                list(argv), capture_output=True, text=True,
                timeout=COMMAND_TIMEOUT_S, check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise HelperError(f"cannot run {argv[0]}: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:500]
            raise HelperError(f"{argv[0]} failed ({proc.returncode}): {detail}")
        return proc.stdout


# ---------------------------------------------------------------------------
# verbs
# ---------------------------------------------------------------------------
def bridge_create(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    bridge = want_iface(params.get("bridge"), "bridge")
    wan = want_iface(params.get("wan"), "wan")
    lan = want_iface(params.get("lan"), "lan")
    if run.dry_run:
        run.run("ip", "link", "add", "name", bridge, "type", "bridge")
    else:
        exists = subprocess.run(  # noqa: S603
            ["ip", "link", "show", "dev", bridge], capture_output=True, check=False
        ).returncode == 0
        if not exists:
            run.run("ip", "link", "add", "name", bridge, "type", "bridge")
    for member in (wan, lan):
        run.run("ip", "link", "set", "dev", member, "master", bridge)
    # FR-01: a transparent bridge carries no IP address — ever.
    run.run("ip", "addr", "flush", "dev", bridge)
    run.run("ip", "link", "set", "dev", bridge, "up")
    run.run("ip", "link", "set", "dev", wan, "up")
    run.run("ip", "link", "set", "dev", lan, "up")
    return {"bridge": bridge, "members": [wan, lan], "has_ip": False}


def bridge_destroy(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    bridge = want_iface(params.get("bridge"), "bridge")
    if not run.dry_run:
        exists = subprocess.run(  # noqa: S603
            ["ip", "link", "show", "dev", bridge], capture_output=True, check=False
        ).returncode == 0
        if not exists:
            return {"bridge": bridge, "existed": False}
    run.run("ip", "link", "set", "dev", bridge, "down")
    run.run("ip", "link", "delete", "dev", bridge, "type", "bridge")
    return {"bridge": bridge, "existed": True}


def bridge_state(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    bridge = want_iface(params.get("bridge"), "bridge")
    if run.dry_run:
        return {"exists": True, "members": [], "has_ip": False, "detail": "dry-run"}
    exists = subprocess.run(  # noqa: S603
        ["ip", "link", "show", "dev", bridge], capture_output=True, check=False
    ).returncode == 0
    if not exists:
        return {"exists": False, "members": [], "has_ip": False, "detail": "no such link"}
    members: list[str] = []
    try:
        raw = json.loads(run.run("ip", "-j", "link", "show", "master", bridge))
        members = [str(link.get("ifname", "")) for link in raw if link.get("ifname")]
    except (json.JSONDecodeError, HelperError):
        pass
    has_ip = False
    try:
        addrs = json.loads(run.run("ip", "-j", "addr", "show", "dev", bridge))
        for link in addrs:
            for addr in link.get("addr_info", []):
                if addr.get("family") in {"inet", "inet6"}:
                    has_ip = True
    except (json.JSONDecodeError, HelperError):
        pass
    return {"exists": True, "members": members, "has_ip": has_ip, "detail": "ok"}


def link_set(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    link = want_iface(params.get("link"), "link")
    up = bool(params.get("up", True))
    run.run("ip", "link", "set", "dev", link, "up" if up else "down")
    return {"link": link, "up": up}


def addr_flush(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    link = want_iface(params.get("link"), "link")
    run.run("ip", "addr", "flush", "dev", link)
    return {"link": link, "flushed": True}


def nft_apply(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    ruleset = str(params.get("ruleset") or "")
    if not ruleset.strip():
        raise HelperError("ruleset is empty")
    if len(ruleset.encode("utf-8")) > MAX_REQUEST_BYTES - 1024:
        raise HelperError("ruleset too large")
    if run.dry_run:
        run.run("nft", "-c", "-f", "<ruleset>")
        run.run("nft", "-f", "<ruleset>")
        return {"applied": True, "dry_run": True}
    with tempfile.NamedTemporaryFile(
        "w", suffix=".nft", prefix="sentrypi-", delete=False, encoding="utf-8"
    ) as handle:
        handle.write(ruleset)
        path = handle.name
    try:
        run.run("nft", "-c", "-f", path)   # syntax check first: a broken ruleset
        run.run("nft", "-f", path)         # must never replace a working one
    finally:
        with contextlib.suppress(OSError):
            os.unlink(path)
    return {"applied": True}


def nft_list(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    if run.dry_run:
        return {"rules": [], "dry_run": True}
    try:
        payload = json.loads(run.run("nft", "-j", "-a", "list", "ruleset"))
    except (json.JSONDecodeError, HelperError):
        return {"rules": []}
    rules = []
    for entry in payload.get("nftables", []):
        rule = entry.get("rule")
        if not rule:
            continue
        rules.append(
            {
                "table": rule.get("table"),
                "chain": rule.get("chain"),
                "handle": rule.get("handle"),
                "exprs": [
                    next(iter(expr), "") for expr in rule.get("expr", []) if expr
                ],
            }
        )
    return {"rules": rules}


def _element(run: Runner, table: str, family: str, set_name: str, element: str, add: bool) -> dict[str, Any]:
    verb = "add" if add else "delete"
    run.run("nft", verb, "element", family, table, set_name, "{", element, "}")
    return {"set": set_name, "element": element, "op": verb}


def nft_block_mac(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    return _element(run, NFT_TABLE_BRIDGE_NAME, NFT_TABLE_BRIDGE, NFT_SET_MACS,
                    want_mac(params.get("mac")), True)


def nft_unblock_mac(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    return _element(run, NFT_TABLE_BRIDGE_NAME, NFT_TABLE_BRIDGE, NFT_SET_MACS,
                    want_mac(params.get("mac")), False)


def nft_block_ip(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    return _element(run, NFT_TABLE_INET_NAME, NFT_TABLE_INET, NFT_SET_IPS,
                    want_ip(params.get("ip")), True)


def nft_unblock_ip(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    return _element(run, NFT_TABLE_INET_NAME, NFT_TABLE_INET, NFT_SET_IPS,
                    want_ip(params.get("ip")), False)


def nft_rate_limit(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    ip = want_ip(params.get("ip"))
    kbps = want_int(params.get("kbps", 512), 1, 1_000_000, "kbps")
    result = _element(run, NFT_TABLE_INET_NAME, NFT_TABLE_INET, NFT_SET_RATE, ip, True)
    # The shipped ruleset enforces one ceiling (512 kbytes/s) for the whole set;
    # kbps stays in the protocol so a parameterised ruleset can use it unchanged.
    result["kbps"] = kbps
    return result


def nft_unrate_limit(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    return _element(run, NFT_TABLE_INET_NAME, NFT_TABLE_INET, NFT_SET_RATE,
                    want_ip(params.get("ip")), False)


# ---------------------------------------------------------------------------
# dnsmasq blocking
# ---------------------------------------------------------------------------
def dns_block(run: Runner, params: dict[str, Any], conf: Path) -> dict[str, Any]:
    domain = want_domain(params.get("domain"))
    line = f"address=/{domain}/#"
    conf.parent.mkdir(parents=True, exist_ok=True)
    existing = conf.read_text(encoding="utf-8").splitlines() if conf.exists() else []
    if line not in existing:
        if not existing:
            existing.append("# Managed by SentryPi — do not edit by hand.")
        existing.append(line)
        tmp = conf.with_suffix(".tmp")
        tmp.write_text("\n".join(existing) + "\n", encoding="utf-8")
        os.replace(tmp, conf)
        return {"domain": domain, "added": True, "conf": str(conf)}
    return {"domain": domain, "added": False, "conf": str(conf)}


def dns_unblock(run: Runner, params: dict[str, Any], conf: Path) -> dict[str, Any]:
    domain = want_domain(params.get("domain"))
    line = f"address=/{domain}/#"
    if not conf.exists():
        return {"domain": domain, "removed": False}
    kept = [
        text for text in conf.read_text(encoding="utf-8").splitlines()
        if text.strip() != line
    ]
    tmp = conf.with_suffix(".tmp")
    tmp.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    os.replace(tmp, conf)
    return {"domain": domain, "removed": line not in kept}


def dnsmasq_reload(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    """Reload dnsmasq, tolerating a box where it is not installed or not running.

    A failed reload never turns a successful dns.block into an error — the block is
    on disk and will apply on the next start; the caller gets a warning instead.
    """
    if run.dry_run:
        run.run("systemctl", "reload", "dnsmasq.service")
        return {"reloaded": True, "dry_run": True}
    strategies: list[list[str]] = []
    if Path("/bin/systemctl").exists() or Path("/usr/bin/systemctl").exists():
        strategies.append(["systemctl", "reload", "dnsmasq.service"])
        strategies.append(["systemctl", "kill", "-s", "HUP", "dnsmasq.service"])
    for argv in strategies:
        if subprocess.run(argv, capture_output=True, check=False).returncode == 0:  # noqa: S603
            return {"reloaded": True}
    # Fall back to signalling the daemon directly.
    try:
        out = subprocess.run(  # noqa: S603
            ["pgrep", "-x", "dnsmasq"], capture_output=True, text=True, check=False
        ).stdout
        pids = [int(p) for p in out.split() if p.strip().isdigit()]
        for pid in pids:
            os.kill(pid, signal.SIGHUP)
        if pids:
            return {"reloaded": True, "pids": pids}
    except (OSError, ValueError):
        pass
    log.warning("dnsmasq reload failed; the block is on disk and applies at next start")
    return {"reloaded": False, "warning": "dnsmasq not running; block saved for next start"}


def ap_not_implemented(run: Runner, params: dict[str, Any]) -> dict[str, Any]:
    raise HelperError("AP mode is not implemented (HIL-10 / OQ-04)")


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------
def build_verbs(conf: Path, run: Runner) -> dict[str, Callable[..., dict[str, Any]]]:
    return {
        "bridge.create": lambda p: bridge_create(run, p),
        "bridge.destroy": lambda p: bridge_destroy(run, p),
        "bridge.state": lambda p: bridge_state(run, p),
        "link.set": lambda p: link_set(run, p),
        "addr.flush": lambda p: addr_flush(run, p),
        "nft.apply": lambda p: nft_apply(run, p),
        "nft.list": lambda p: nft_list(run, p),
        "nft.block_mac": lambda p: nft_block_mac(run, p),
        "nft.unblock_mac": lambda p: nft_unblock_mac(run, p),
        "nft.block_ip": lambda p: nft_block_ip(run, p),
        "nft.unblock_ip": lambda p: nft_unblock_ip(run, p),
        "nft.rate_limit": lambda p: nft_rate_limit(run, p),
        "nft.unrate_limit": lambda p: nft_unrate_limit(run, p),
        "dns.block": lambda p: dns_block(run, p, conf),
        "dns.unblock": lambda p: dns_unblock(run, p, conf),
        "dnsmasq.reload": lambda p: dnsmasq_reload(run, p),
        "ap.start": lambda p: ap_not_implemented(run, p),
        "ap.stop": lambda p: ap_not_implemented(run, p),
    }


def handle(raw: bytes, verbs: dict[str, Callable[..., dict[str, Any]]]) -> dict[str, Any]:
    if len(raw) > MAX_REQUEST_BYTES:
        return {"ok": False, "error": "request too large"}
    try:
        request = json.loads(raw.decode("utf-8"))
        verb = request["verb"]
        params = request.get("params") or {}
        if not isinstance(params, dict):
            raise TypeError("params must be an object")
    except (json.JSONDecodeError, KeyError, TypeError, UnicodeDecodeError):
        return {"ok": False, "error": "malformed request; expected {verb, params}"}

    handler = verbs.get(str(verb))
    if handler is None:
        return {"ok": False, "error": f"verb not allowed: {verb!r}"}
    try:
        result = handler(params)
    except HelperError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # noqa: BLE001 - the socket must always get an answer
        log.exception("verb %s crashed", verb)
        return {"ok": False, "error": f"internal error: {exc}"}
    return {"ok": True, "result": result}


# ---------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------
def peer_allowed(conn: socket.socket, expected_uid: int | None) -> bool:
    if expected_uid is None:
        return True
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    except OSError:
        return True  # platform without SO_PEERCRED: rely on socket file mode
    uid = int.from_bytes(creds[4:8], byteorder=sys.byteorder)
    return uid == expected_uid


def serve(sock_path: Path, verbs: dict[str, Callable[..., dict[str, Any]]],
          expected_uid: int | None, ready: Any = None) -> None:
    if not hasattr(socket, "AF_UNIX"):
        raise SystemExit(
            "sentrypi-helper: this platform has no AF_UNIX sockets; "
            "the helper runs on the Linux appliance only"
        )
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    os.chmod(sock_path, 0o660)
    server.listen(8)
    log.info("helper listening on %s", sock_path)
    if ready is not None:
        ready.set()
    try:
        while True:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(READ_TIMEOUT_S)
                try:
                    if not peer_allowed(conn, expected_uid):
                        conn.sendall(b'{"ok": false, "error": "permission denied for uid"}\n')
                        continue
                    buf = b""
                    while b"\n" not in buf and len(buf) <= MAX_REQUEST_BYTES:
                        chunk = conn.recv(8192)
                        if not chunk:
                            break
                        buf += chunk
                    response = handle(buf.split(b"\n", 1)[0], verbs)
                except (OSError, TimeoutError):
                    continue
                with contextlib.suppress(OSError):
                    conn.sendall(
                        json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n"
                    )
    finally:
        server.close()
        if sock_path.exists():
            sock_path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sentrypi-helper")
    parser.add_argument("--socket", default="/run/sentrypi/helper.sock")
    parser.add_argument("--peer-uid", default="",
                        help="accept connections only from this user (name or uid)")
    parser.add_argument("--dnsmasq-conf", default="/etc/dnsmasq.d/sentrypi-block.conf")
    parser.add_argument("--dry-run", action="store_true",
                        help="log commands instead of executing them (tests)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")

    expected_uid: int | None = None
    if args.peer_uid:
        try:
            expected_uid = int(args.peer_uid)
        except ValueError:
            if pwd is None:
                print("sentrypi-helper: --peer-uid must be numeric on this platform", file=sys.stderr)
                return 2
            try:
                expected_uid = pwd.getpwnam(args.peer_uid).pw_uid
            except KeyError:
                print(f"sentrypi-helper: unknown user {args.peer_uid!r}", file=sys.stderr)
                return 2

    runner = Runner(dry_run=args.dry_run)
    verbs = build_verbs(Path(args.dnsmasq_conf), runner)
    with contextlib.suppress(KeyboardInterrupt):
        serve(Path(args.socket), verbs, expected_uid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
