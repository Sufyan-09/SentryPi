"""HAL error types.

Every real driver wraps its failure in ``HalError``. Callers must never see a bare
``subprocess.CalledProcessError`` or a ``FileNotFoundError`` from ``/sys``: those
are HAL details, and leaking them would couple business logic to the platform.
"""

from __future__ import annotations


class HalError(RuntimeError):
    """Base class for all hardware-access failures."""

    def __init__(self, message: str, *, operation: str = "", detail: str = "") -> None:
        self.operation = operation
        self.detail = detail
        super().__init__(message)

    def __str__(self) -> str:
        base = super().__str__()
        extra = []
        if self.operation:
            extra.append(f"op={self.operation}")
        if self.detail:
            extra.append(f"detail={self.detail.strip()[:400]}")
        return f"{base} [{', '.join(extra)}]" if extra else base


class HalUnavailable(HalError):
    """The capability is not present on this platform (e.g. ``nft`` on Windows)."""


class HalPermissionDenied(HalError):
    """The capability exists but we lack privilege — route via the helper (D-04)."""


class HalCancelled(HalError):
    """The caller's permission ended while the operation ran, so it was stopped."""


class HalTimeout(HalError):
    """A bounded hardware operation exceeded its deadline."""
