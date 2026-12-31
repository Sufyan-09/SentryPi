"""The permission to check one device actively (Stage 19C.1, D03).

Listening to a network and sending something to a device are different things. Consent to
monitoring does not contain this permission, and neither does the permission for another device.

* One record for each device, given by a signed-in user, bound to the device's MAC address.
* It ends by itself (30 days unless something else is said, at most 90), when somebody withdraws it,
  and together with the consent to monitoring. Nothing renews it.
* The scan at 02:00 needs it to say so explicitly; a permission for scans by hand is not enough.
* Like the consent it counts only while the database and a permit file agree (``permits.py``).

It replaces no other rule: a fragile device, one in its first 24 hours, an address outside the
network or in dispute, and a port scan without its own confirmation are refused all the same.
"""

from __future__ import annotations

import logging
import threading
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Device
from sentrypi.services.onboarding.permits import STORE_ERRORS, Permits
from sentrypi.storage.repos import RemediationRepo, SettingsRepo

log = logging.getLogger(__name__)

KEY = "scan_permissions"
DEFAULT_DAYS = 30
MAX_DAYS = 90
PERMISSION_TEXT = (
    "I may have this device checked: it is mine, or whoever it belongs to has agreed."
)
PERMISSION_DETAILS = (
    "SentryPi connects to common ports of this device and asks what program answers. The device may log it, "
    "and a sensitive device may react badly. No password is tried and nothing is changed.",
    "For known problems it looks up the program's name and version on the internet, without any address.",
    "This is separate from the consent to monitoring and holds for this device only, until the day shown, or "
    "until you withdraw it.",
)


def permit_name(device_id: str) -> str:
    return f"scan-{device_id}"


class ScanPermissions:
    def __init__(self, settings: SettingsRepo, audit: RemediationRepo, permits: Permits) -> None:
        self.settings = settings
        self.audit = audit
        self.permits = permits
        #: Withdrawn, and not stored completely yet: device -> who. They count as withdrawn.
        self.unsaved: dict[str, str] = {}
        self._lock = threading.RLock()  # one change at a time

    def _all(self) -> dict[str, dict[str, Any]]:
        stored = self.settings.get(KEY, {})
        if not isinstance(stored, dict):
            return {}
        return {str(key): value for key, value in stored.items() if isinstance(value, dict)}

    # -- judging ---------------------------------------------------------------------------
    def refusal(self, device: Device, now: float, *, scheduled: bool = False) -> str | None:
        """Why this device must not be checked, or None. What cannot be read is no permission."""
        if device.device_id in self.unsaved:
            return "the permission to check this device was withdrawn"
        try:
            record = self._all().get(device.device_id)
            if record is None:
                return "nobody has given permission to check this device"
            grant = record.get("grant")
            if not isinstance(grant, str) or not grant or self.permits.read(permit_name(device.device_id)) != grant:
                return "the permission to check this device is not confirmed; give it again"
            given, until = float(record["at"]), float(record["until"])
        except STORE_ERRORS as exc:
            log.error("the permission to check %s cannot be read: %s", device.device_id, exc)
            return "the permission to check this device cannot be read"
        except (KeyError, TypeError, ValueError):
            return "the permission to check this device is damaged; give it again"
        if record.get("mac") != device.mac:
            return "the permission was given for another device"
        if not given <= now < until or until - given > MAX_DAYS * 86400:
            return "the permission to check this device has ended"
        if scheduled and record.get("nightly") is not True:
            return "the permission does not include the nightly check"
        return None

    def describe(self, device: Device, now: float) -> dict[str, Any]:
        """What the consoles show. No MAC address and no number."""
        why = self.refusal(device, now)
        try:
            record = self._all().get(device.device_id) or {}
        except STORE_ERRORS:
            record = {}
        shown = {"given": why is None, "reason": why}
        if why is None:
            shown |= {"given_by": record.get("by"), "given_ts": record.get("at"), "until_ts": record.get("until"),
                      "nightly": record.get("nightly") is True}
        return shown

    # -- changing --------------------------------------------------------------------------
    def give(self, device: Device, *, actor: str, days: int = DEFAULT_DAYS, nightly: bool = False,
             now: float) -> dict[str, Any]:
        if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_DAYS:
            raise ValueError(f"days must be a whole number from 1 to {MAX_DAYS}")
        if not isinstance(nightly, bool):
            raise ValueError("nightly must be true or false")
        grant = new_id("sp-")
        record = {"grant": grant, "mac": device.mac, "by": actor, "at": now, "until": now + days * 86400,
                  "nightly": nightly}
        with self._lock:
            with self.settings.db.transaction():
                self.settings.set(KEY, {**self._all(), device.device_id: record})
                self._log("given", device.device_id, actor, now, {"days": days, "nightly": nightly})
                self.permits.write(permit_name(device.device_id), grant)
            self.unsaved.pop(device.device_id, None)
        return self.describe(device, now)

    def withdraw(self, device_id: str, *, actor: str, now: float) -> bool:
        """End a permission. False when there was none. ``STORE_ERRORS`` when neither place took it.

        It has ended in this process in any case, and :meth:`retry` goes on storing it.
        """
        with self._lock:
            known = True
            try:
                known = device_id in self._all()
            except STORE_ERRORS:
                log.exception("the permissions to check devices cannot be read")
            if not known and device_id not in self.unsaved:
                return False
            self.unsaved[device_id] = actor
            self._store(device_id, now)
            return True

    def withdraw_all(self, *, actor: str, now: float) -> None:
        """Together with the consent to monitoring. What cannot be stored is tried again."""
        names: set[str] = set()
        for read in (lambda: set(self._all()),
                     lambda: {n.removeprefix("scan-") for n in self.permits.names() if n.startswith("scan-")}):
            try:
                names |= read()
            except STORE_ERRORS as exc:
                log.error("the permissions to check devices cannot be read: %s", exc)
        with self._lock:
            for device_id in names:
                self.unsaved.setdefault(device_id, actor)
            self.retry(now)

    def retry(self, now: float) -> None:
        with self._lock:
            for device_id in list(self.unsaved):
                try:
                    self._store(device_id, now)
                except STORE_ERRORS as exc:
                    log.error("a withdrawn permission to check a device could not be stored: %s", exc)

    def survives_restart(self, device_id: str) -> bool:
        """Whether a withdrawal that is not stored yet would still count after a restart."""
        try:
            return self.permits.read(permit_name(device_id)) is None
        except OSError:
            return False

    def _store(self, device_id: str, now: float) -> None:
        failed: BaseException | None = None
        try:
            self.permits.remove(permit_name(device_id))
        except OSError as exc:
            failed = exc
        with self.settings.db.transaction():
            left = self._all()
            if left.pop(device_id, None) is not None:
                self.settings.set(KEY, left)
                self._log("withdrawn", device_id, self.unsaved.get(device_id, "system"), now, {})
        if failed is not None:
            raise failed
        self.unsaved.pop(device_id, None)

    def _log(self, status: str, device_id: str, actor: str, now: float, params: dict[str, Any]) -> None:
        self.audit.append(action_id=new_id("sp-"), action="scan_permission", target=device_id, actor=actor, status=status,
                          device_id=device_id, params=params, ts=now)

    # -- a restored backup must not bring an old permission back -----------------------------
    def snapshot(self) -> dict[str, Any]:
        return {device_id: record for device_id, record in self._all().items() if device_id not in self.unsaved}

    def reinstate(self, snapshot: dict[str, Any]) -> None:
        self.settings.set(KEY, snapshot)
