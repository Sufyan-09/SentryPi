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
* "Executed" means that the block was read back from the active rules. What cannot be read is
  ``uncertain``, never a success, and can still be undone. After a restart every open action
  is compared with the rules again (``reconcile``); nothing is applied again by itself.
"""

from __future__ import annotations

import hashlib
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
INVERSE = {
    "block_mac": "unblock_mac", "block_ip": "unblock_ip", "rate_limit": "unrate_limit", "dns_block": "unblock_dns",
}
# Blocks of one device, named by its address. The others name a website or undo something.
DEVICE_BLOCKS = ("block_mac", "block_ip", "rate_limit")
# An action in one of these may be in force, so it can be undone.
UNDOABLE = ("executed", "uncertain")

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
        ready: Callable[[str, dict[str, Any]], str | None] = lambda action, params: None,
        owner: Callable[[str, str], str | None] = lambda action, target: None,
        moved: Callable[[str, str, str], str | None] = lambda action, target, device_id: None,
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
        #: ``(action, params)`` -> why this block would have no effect right now, or None.
        #: Not asked for undoing: a rule that is left over can always be removed.
        self.ready = ready
        #: ``(action, target)`` -> the id of the device that has this address now, or None.
        self.owner = owner
        #: ``(action, target, device_id)`` -> why the target is not (or no longer) that device, or None.
        self.moved = moved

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
        session: str = "",
    ) -> RemediationAction:
        """Record intent. Sends nothing to the kernel.

        The returned record carries the one-time token; the database keeps only a digest of it
        and of ``session``, the login it was given to.
        """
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
        elsewhere = None
        if refusal is None and action in DEVICE_BLOCKS:
            # Bound to the device from here on: an address can pass to another one before the
            # confirmation, and the block would hit that one.
            device_id = device_id or self.owner(action, target)
            elsewhere = self.moved(action, target, device_id) if device_id else None
        if refusal is not None or elsewhere is not None:
            self.audit.append(
                action_id=action_id, action=action, target=target, actor=actor, status="refused",
                device_id=device_id, alert_id=alert_id, params=params, error=refusal or elsewhere, ts=now,
            )
            if refusal is not None:
                raise ProtectedTarget(refusal)
            raise InvalidTarget(str(elsewhere))
        self._check_ready(action, params)

        token = new_token(16)
        record = RemediationAction(
            action_id=action_id,
            action=action,
            target=target,
            device_id=device_id,
            requested_ts=now,
            requested_by=actor,
            status="pending",
            confirm_token=_seal(token, session),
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
        record.confirm_token = token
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
        session: str = "",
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
        if not token or not hmac.compare_digest(_seal(str(token), session), record.confirm_token):
            self.audit.append(
                action_id=action_id, action=record.action, target=record.target, actor=actor,
                status="rejected", device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error="confirmation token mismatch, or another session", ts=now,
            )
            raise ConfirmationRequired(
                "confirmation token does not match: confirm in the session that asked for the action"
            )

        return self.execute(record, actor=actor, now=now)

    def execute(self, record: RemediationAction, *, actor: str, now: float) -> dict[str, Any]:
        """Internal. Callers must arrive via ``confirm`` (T-RM-05)."""
        self._deadline_check(record, now)
        refusal = self._refusal(record.action, record.target)
        elsewhere = None
        if refusal is None and record.action in DEVICE_BLOCKS:
            if record.device_id:
                elsewhere = self.moved(record.action, record.target, record.device_id)
            elif self.owner(record.action, record.target):
                elsewhere = f"{record.target} belonged to no device when this was asked for, and does now"
        if refusal is not None or elsewhere is not None:  # since the request
            if self.pending.transition(record.action_id, "pending", "refused"):
                self.audit.append(
                    action_id=record.action_id, action=record.action, target=record.target, actor=actor,
                    status="refused", device_id=record.device_id, alert_id=record.alert_id,
                    params=record.params, error=refusal or elsewhere, ts=now,
                )
            if refusal is not None:
                raise ProtectedTarget(refusal)
            raise InvalidTarget(str(elsewhere))
        self._check_ready(record.action, record.params)
        if not self.pending.transition(record.action_id, "pending", "executing"):
            raise ConfirmationRequired(f"action {record.action_id} was already confirmed")

        action, applied = record.action, True
        if action == "unblock":
            action, applied = str(record.params.get("original_action")), False

        try:
            if record.action == "unblock":
                self._apply_unblock(record)
            else:
                self.bridge.apply_remediation(record.action, record.target, **record.params)
        except Exception as exc:  # noqa: BLE001 - whatever went wrong, the owner must read it
            log.error("remediation %s failed: %s", record.action, exc,
                      exc_info=not isinstance(exc, (HalError, RemediationError)))
            error = _failure(exc)
            # Only a timeout leaves open what was done, so only then the rules decide.
            found = self.bridge.in_force(action, record.target) if isinstance(exc, HalTimeout) else (not applied)
        else:
            error = NOT_THERE if applied else STILL_THERE
            found = self.bridge.in_force(action, record.target)
            if found is None:
                error = UNREADABLE

        if found is None or found != applied:
            status = "uncertain" if found is None else "failed"
            self.pending.set_status(record.action_id, status, error=error)
            self.audit.append(
                action_id=record.action_id, action=record.action, target=record.target, actor=actor,
                status=status, device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error=error, ts=now,
            )
            return {"ok": False, "error": error, "status": status, "action_id": record.action_id}

        self.pending.set_status(record.action_id, "executed")
        self.audit.append(
            action_id=record.action_id, action=record.action, target=record.target, actor=actor,
            status="executed", device_id=record.device_id, alert_id=record.alert_id,
            params=record.params, result=f"{record.action} applied to {record.target}", ts=now,
        )
        if not applied:
            self._ended(action, record.target, actor=actor, now=now, by=record.action_id)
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
        was = original.status
        if was not in UNDOABLE:
            raise ConfirmationRequired(f"cannot roll back an action that is {was}")
        inverse = INVERSE.get(original.action)
        if inverse is None:
            raise RemediationError(f"no rollback defined for {original.action!r}")
        if not self.pending.transition(action_id, was, "rolling_back"):
            raise ConfirmationRequired(f"action {action_id} is already being rolled back")
        try:
            # Route through the manager so the operation is the same one a
            # remediation uses (and so a future audit hook cannot be bypassed).
            self.bridge.rollback_remediation(original.action, original.target)
        except Exception as exc:  # noqa: BLE001 - the block is still there: say so, allow a retry
            error = _failure(exc)
            found = self.bridge.in_force(original.action, original.target) if isinstance(exc, HalTimeout) else True
        else:
            found = self.bridge.in_force(original.action, original.target)
            error = UNREADABLE if found is None else STILL_THERE
        if found is not False:
            # Not known to be gone: it stays an action that can be undone.
            self.pending.set_status(action_id, "uncertain" if found is None else was, error=error)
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
        self._ended(original.action, original.target, actor=actor, now=now, by=original.action_id)
        return {"ok": True, "action": inverse, "target": original.target}

    def _ended(self, action: str, target: str, *, actor: str, now: float, by: str) -> None:
        """The block is gone, so no earlier action may still claim to be holding it."""
        for other in self.pending.in_status(*UNDOABLE):
            if (other.action, other.target) != (action, target) or other.action_id == by:
                continue
            if self.pending.transition(other.action_id, other.status, "rolled_back"):
                self.audit.append(
                    action_id=other.action_id, action=INVERSE[action], target=target, actor=actor,
                    status="rolled_back", device_id=other.device_id, alert_id=other.alert_id, params={},
                    result=f"undone together with {by}", rollback_of=other.action_id, ts=now,
                )

    # ------------------------------------------------------------------
    # after a restart
    # ------------------------------------------------------------------
    def reconcile(self, now: float | None = None) -> list[str]:
        """Compare what the records say with the active rules. Called once at the start.

        A crash can leave an action half done, and a reboot empties the firewall. The records
        are corrected; the rules are only read, so no block comes back without a person asking.
        Returns the action IDs whose state changed.
        """
        now = now if now is not None else time.time()
        changed = []
        for record in self.pending.in_status("executing", "rolling_back", *UNDOABLE):
            interrupted = record.status in ("executing", "rolling_back")
            action, applied = record.action, True
            if action == "unblock":
                if not interrupted:
                    continue  # done: there is nothing left that could be in force
                action, applied = str(record.params.get("original_action")), False
            found = None if self.unavailable else self.bridge.in_force(action, record.target)
            if not interrupted and (found is None or (found and record.status == "executed")):
                continue
            status, note = _settled(record.status, found, applied)
            if status == record.status or not self.pending.transition(record.action_id, record.status, status):
                continue
            self.audit.append(
                action_id=record.action_id, action=record.action, target=record.target, actor="system",
                status=status, device_id=record.device_id, alert_id=record.alert_id,
                params=record.params, error=note, ts=now,
            )
            log.warning("remediation %s of %s is now %s: %s", record.action, record.target, status, note)
            changed.append(record.action_id)
        return changed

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
    def _check_ready(self, action: str, params: dict[str, Any]) -> None:
        """Refuse a block that would have no effect; an owner would trust it."""
        if action == "unblock":
            return
        why = self.ready(action, params)
        if why is not None:
            raise RemediationError(why)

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


NOT_THERE = "The block was accepted, but it is not in the active rules: the device is not blocked"
STILL_THERE = "The change was accepted, but the block is still in the active rules"
UNREADABLE = "The active rules could not be read, so it is not known whether this took effect"


def _seal(token: str, session: str) -> str:
    """What is kept of a confirmation token: useless without the login it was given to."""
    return hashlib.sha256(f"{token}\0{session}".encode("utf-8", "replace")).hexdigest()


def _settled(status: str, found: bool | None, applied: bool) -> tuple[str, str]:
    """What an action found at the start turned out to be, given whether its block is in force."""
    cut = "SentryPi stopped while this was being done. "
    if status in ("executing", "rolling_back") and found is None:
        return "uncertain", cut + UNREADABLE
    if status == "executing":
        if found == applied:
            return "executed", cut + "The active rules show that it took effect"
        return "failed", cut + "The active rules show that it did not take effect"
    if status == "rolling_back":
        if found:
            return "executed", cut + "The block is still in the active rules"
        return "rolled_back", cut + "The block is no longer in the active rules"
    if found:  # was uncertain
        return "executed", "The active rules show that it is in force"
    return "not_in_force", "The block is no longer in the active rules, for example after a reboot of SentryPi"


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
