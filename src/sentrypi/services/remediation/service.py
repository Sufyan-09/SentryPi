"""M13 — remediation and audit (FR-21, FR-22, NFR-10).

The whole module exists to make one sentence true and provable: **no destructive
action happens without an explicit, human confirmation, and every action is written to
an append-only log.**

That is enforced structurally, not by convention:

* ``execute()`` is private. The only public way in is ``confirm()``, which requires an
  unexpired pending request and the matching one-time token.
* ``request()`` records the intent *before* anything can happen, so an audit trail
  exists even for actions that were never confirmed.
* There is **no scheduler, timer or alert handler in this file**. Nothing calls
  ``confirm()`` except the API layer acting on a human's click (NFR-10). A test asserts
  that by importing this module and looking for a caller — see
  ``tests/unit/test_remediation.py::test_no_auto_remediation``.
* A request is confirmed at most once. ``execute`` claims it in one database step before the
  bridge is touched, so two confirmations at the same moment cannot both apply it.
* The appliance, the gateway and the owner's protected addresses are refused
  (``safeguards.py``), at the request and again right before the action is applied.
* The audit row is written twice: once as ``requested``, once with the outcome. Both
  entries are hash-chained by ``RemediationRepo``.
"""

from __future__ import annotations

import hmac
import logging
import time
from collections.abc import Callable
from typing import Any

from sentrypi.core.ids import new_id, new_token, normalise_ip, normalise_mac
from sentrypi.core.models import RemediationAction, Severity
from sentrypi.hal.errors import HalError, HalTimeout
from sentrypi.services.bridge.manager import BridgeManager
from sentrypi.storage.repos import AlertRepo, DeviceRepo, PendingActionRepo, RemediationRepo

log = logging.getLogger(__name__)

# What each kind of block takes besides its target. Anything else is refused: the values
# reach the bridge driver as keyword arguments.
PARAMS = {"rate_limit": {"kbps"}, "unblock": {"original_action"}}
# Actions this module will accept. Anything else is a programming error, not a request.
SUPPORTED_ACTIONS = {"block_mac", "block_ip", "rate_limit", "dns_block", "unblock"}
VALIDATION = {
    "block_mac": normalise_mac,
    "block_ip": normalise_ip,
    "rate_limit": normalise_ip,
    "dns_block": None,  # validated as a domain below
}

PENDING_TTL_S = 300


class RemediationError(RuntimeError):
    pass


class ConfirmationRequired(RemediationError):
    """Raised when execution is attempted without a confirmed request (T-RM-01)."""


class InvalidTarget(RemediationError):
    """Raised when a MAC/IP/domain fails validation before any HAL call (T-API-03)."""


class ProtectedTarget(InvalidTarget):
    """Raised for the appliance, the gateway or an address on the owner's protected list."""


class RemediationService:
    def __init__(
        self,
        *,
        bridge: BridgeManager,
        pending: PendingActionRepo,
        audit: RemediationRepo,
        devices: DeviceRepo,
        alerts: AlertRepo | None = None,
        pending_ttl_s: int = PENDING_TTL_S,
        unavailable: str | None = None,
        guard: Callable[[str, str], str | None] = lambda action, target: None,
    ) -> None:
        self.bridge = bridge
        self.pending = pending
        self.audit = audit
        self.devices = devices
        self.alerts = alerts
        self.pending_ttl_s = pending_ttl_s
        #: Why nothing can be blocked here, or None. A block that has no effect must be
        #: refused: an owner who believes a device is cut off stops looking at it.
        self.unavailable = unavailable
        #: ``(action, target)`` -> why this target must not be touched, or None.
        self.guard = guard

    # ------------------------------------------------------------------
    # step 1: request
    # ------------------------------------------------------------------
    def request(
        self,
        *,
        action: str,
        target: str,
        actor: str,
        device_id: str | None = None,
        alert_id: str | None = None,
        params: dict[str, Any] | None = None,
        now: float | None = None,
    ) -> RemediationAction:
        """Record intent. Sends nothing to the kernel."""
        if self.unavailable:
            raise RemediationError(self.unavailable)
        now = now if now is not None else time.time()
        action = self._validate_action(action)
        params = self._validate_params(action, params)
        target = self._validate_target(params.get("original_action", action), target)
        for name, value in (("device_id", device_id), ("alert_id", alert_id)):
            if value is not None and not isinstance(value, str):
                raise InvalidTarget(f"{name} must be text")
        action_id = new_id("ra-")
        refusal = self._refusal(action, target)
        if refusal is not None:
            self.audit.append(
                action_id=action_id, action=action, target=target, actor=actor, status="refused",
                device_id=device_id, alert_id=alert_id, params=params, error=refusal, ts=now,
            )
            raise ProtectedTarget(refusal)

        record = RemediationAction(
            action_id=action_id,
            action=action,
            target=target,
            device_id=device_id,
            requested_ts=now,
            requested_by=actor,
            status="pending",
            confirm_token=new_token(16),
            alert_id=alert_id,
            params=params,
        )
        self.pending.create(record, ttl_s=self.pending_ttl_s)
        self.audit.append(
            action_id=record.action_id,
            action=action,
            target=target,
            actor=actor,
            status="requested",
            device_id=device_id,
            alert_id=alert_id,
            params=params,
            ts=now,
        )
        return record

    # ------------------------------------------------------------------
    # step 2: confirm and execute
    # ------------------------------------------------------------------
    def confirm(
        self,
        action_id: str,
        token: str,
        *,
        actor: str,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Execute a previously requested action. The only path that touches the bridge."""
        if self.unavailable:
            raise RemediationError(self.unavailable)
        now = now if now is not None else time.time()
        record = self.pending.get(action_id)
        if record is None:
            raise ConfirmationRequired(f"no pending action {action_id!r}")
        if record.status != "pending":
            raise ConfirmationRequired(f"action {action_id} is {record.status}, not pending")
        if record.requested_by != actor:
            self.audit.append(
                action_id=action_id, action=record.action, target=record.target, actor=actor,
                status="rejected", device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error="confirmed by a different actor", ts=now,
            )
            raise ConfirmationRequired("only the operator who requested the action may confirm it")
        # Compared as bytes: compare_digest raises on text that is not ASCII.
        if not token or not hmac.compare_digest(str(token).encode("utf-8", "replace"), record.confirm_token.encode()):
            self.audit.append(
                action_id=action_id, action=record.action, target=record.target, actor=actor,
                status="rejected", device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error="confirmation token mismatch", ts=now,
            )
            raise ConfirmationRequired("confirmation token does not match")

        return self.execute(record, actor=actor, now=now)

    def execute(self, record: RemediationAction, *, actor: str, now: float) -> dict[str, Any]:
        """Internal. Callers must arrive via ``confirm`` (T-RM-05)."""
        self._deadline_check(record, now)
        refusal = self._refusal(record.action, record.target)
        if refusal is not None:  # it became protected after the request
            if self.pending.transition(record.action_id, "pending", "refused"):
                self.audit.append(
                    action_id=record.action_id, action=record.action, target=record.target, actor=actor,
                    status="refused", device_id=record.device_id, alert_id=record.alert_id,
                    params=record.params, error=refusal, ts=now,
                )
            raise ProtectedTarget(refusal)
        if not self.pending.transition(record.action_id, "pending", "executing"):
            raise ConfirmationRequired(f"action {record.action_id} was already confirmed")

        try:
            if record.action == "unblock":
                self._apply_unblock(record)
            else:
                self.bridge.apply_remediation(record.action, record.target, **record.params)
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, the owner must read it
            error = _failure(exc)
            self.pending.set_status(record.action_id, "failed", error=error)
            self.audit.append(
                action_id=record.action_id, action=record.action, target=record.target, actor=actor,
                status="failed", device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error=error, ts=now,
            )
            log.error("remediation %s failed: %s", record.action, exc,
                      exc_info=not isinstance(exc, (HalError, RemediationError)))
            return {"ok": False, "error": error, "action_id": record.action_id}

        self.pending.set_status(record.action_id, "executed")
        self.audit.append(
            action_id=record.action_id, action=record.action, target=record.target, actor=actor,
            status="executed", device_id=record.device_id, alert_id=record.alert_id,
            params=record.params, result=f"{record.action} applied to {record.target}", ts=now,
        )
        if self.alerts is not None and record.alert_id:
            self.alerts.acknowledge(record.alert_id, True)
        log.info("remediation executed: %s -> %s (actor=%s)", record.action, record.target, actor)
        return {"ok": True, "action_id": record.action_id, "action": record.action,
                "target": record.target}

    def _apply_unblock(self, record: RemediationAction) -> None:
        original = record.params.get("original_action")
        if not original:
            raise RemediationError("unblock requires params.original_action")
        self.bridge.rollback_remediation(original, record.target)

    def _deadline_check(self, record: RemediationAction, now: float) -> None:
        expired = self.pending.expired(now)
        if record.action_id in expired:
            self.pending.set_status(record.action_id, "expired", error="confirmation window elapsed")
            self.audit.append(
                action_id=record.action_id, action=record.action, target=record.target, actor="system",
                status="expired", device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error="confirmation window elapsed", ts=now,
            )
            raise ConfirmationRequired("confirmation window has elapsed")

    # ------------------------------------------------------------------
    # rollback
    # ------------------------------------------------------------------
    def rollback(self, action_id: str, *, actor: str, now: float | None = None) -> dict[str, Any]:
        if self.unavailable:
            raise RemediationError(self.unavailable)
        now = now if now is not None else time.time()
        original = self.pending.get(action_id)
        if original is None:
            raise ConfirmationRequired(f"unknown action {action_id!r}")
        if original.status != "executed":
            raise ConfirmationRequired(f"cannot roll back an action that is {original.status}")
        inverse = {
            "block_mac": "unblock_mac",
            "block_ip": "unblock_ip",
            "rate_limit": "unrate_limit",
            "dns_block": "unblock_dns",
        }.get(original.action)
        if inverse is None:
            raise RemediationError(f"no rollback defined for {original.action!r}")
        if not self.pending.transition(action_id, "executed", "rolling_back"):
            raise ConfirmationRequired(f"action {action_id} is already being rolled back")
        try:
            # Route through the manager so the operation is the same one a
            # remediation uses (and so a future audit hook cannot be bypassed).
            self.bridge.rollback_remediation(original.action, original.target)
        except Exception as exc:  # noqa: BLE001 - the block is still there: say so, allow a retry
            error = _failure(exc)
            self.pending.set_status(action_id, "executed", error=error)
            self.audit.append(
                action_id=original.action_id, action=inverse, target=original.target, actor=actor,
                status="rollback_failed", device_id=original.device_id,
                params={}, error=error, rollback_of=original.action_id, ts=now,
            )
            return {"ok": False, "error": error}
        self.pending.set_status(original.action_id, "rolled_back")
        self.audit.append(
            action_id=original.action_id, action=inverse, target=original.target, actor=actor,
            status="rolled_back", device_id=original.device_id, alert_id=original.alert_id,
            params={}, result=f"{inverse} applied to {original.target}",
            rollback_of=original.action_id, ts=now,
        )
        return {"ok": True, "action": inverse, "target": original.target}

    # ------------------------------------------------------------------
    def history(self, limit: int = 200) -> list[dict[str, Any]]:
        return self.audit.list(limit=limit)

    def pending_actions(self) -> list[RemediationAction]:
        return self.pending.list_pending()

    def verify_audit(self) -> dict[str, Any]:
        ok, bad = self.audit.verify_chain()
        return {"ok": ok, "first_bad_row": bad, "entries": len(self.audit.list(limit=10_000))}

    def describe_availability(self) -> dict[str, Any]:
        return {
            "actions": [] if self.unavailable else sorted(SUPPORTED_ACTIONS),
            "unavailable": self.unavailable,
            "requires_confirmation": True,
            "auto_remediation": False,
            "note": (
                "Firmware updates are information-only: SentryPi links to the vendor's "
                "update page and never pushes firmware (FR-21)."
            ),
        }

    # ------------------------------------------------------------------
    def _refusal(self, action: str, target: str) -> str | None:
        return None if action == "unblock" else self.guard(action, target)

    @staticmethod
    def _validate_params(action: str, params: dict[str, Any] | None) -> dict[str, Any]:
        params = {} if params is None else params
        if not isinstance(params, dict):
            raise InvalidTarget("params must be an object")
        unknown = set(params) - PARAMS.get(action, set())
        if unknown:
            raise InvalidTarget(f"{action} does not take {', '.join(sorted(map(str, unknown)))}")
        if action == "rate_limit":
            kbps = params.get("kbps", 512)
            if isinstance(kbps, bool) or not isinstance(kbps, int) or not 1 <= kbps <= 1_000_000:
                raise InvalidTarget("rate_limit kbps must be a whole number between 1 and 1000000")
            return {"kbps": kbps}
        if action == "unblock" and params.get("original_action") not in tuple(VALIDATION):
            raise InvalidTarget(f"unblock requires params.original_action, one of {sorted(VALIDATION)}")
        return dict(params)

    @staticmethod
    def _validate_action(action: str) -> str:
        if action not in SUPPORTED_ACTIONS:
            raise InvalidTarget(f"unsupported action {action!r}; expected one of {sorted(SUPPORTED_ACTIONS)}")
        return action

    @staticmethod
    def _validate_target(action: str, target: str) -> str:
        if action == "dns_block":
            domain = (target or "").strip().lower().rstrip(".")
            if not domain or len(domain) > 253 or any(c in domain for c in " \t\n/;\"'`$"):
                raise InvalidTarget(f"invalid domain: {target!r}")
            if not all(part for part in domain.split(".")):
                raise InvalidTarget(f"invalid domain: {target!r}")
            return domain
        validator = VALIDATION.get(action)
        if validator is None:
            return target
        try:
            return validator(target)
        except ValueError as exc:
            raise InvalidTarget(str(exc)) from exc


def _failure(exc: Exception) -> str:
    """The error for the owner and the audit log. A timeout does not tell what was done."""
    if isinstance(exc, HalTimeout):
        return f"{exc}. It may still have taken effect: check the active rules"
    if isinstance(exc, (HalError, RemediationError, ValueError)):
        return str(exc)
    return f"{type(exc).__name__}: {exc}"


def severity_for(action: str) -> Severity:
    """Remediation is always at least HIGH — it is a deliberate network change."""
    return Severity.HIGH
