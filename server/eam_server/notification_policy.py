"""Single source for notification policy, separate from endpoint/MQTT delivery."""

from dataclasses import dataclass, fields
import math
import os

PENDING, LEASED, DELIVERED, FAILED, EXPIRED, CANCELLED = (
    "pending", "leased", "delivered", "failed", "expired", "cancelled")
ACTIVE = (PENDING, LEASED)
TERMINAL = (DELIVERED, FAILED, EXPIRED, CANCELLED)
STATUSES = ACTIVE + TERMINAL
STATE_ID = 1
HTTP_TIMEOUT_S = 10.0
LEASE_SECONDS = 120.0
POLL_SECONDS = 1.0
ERROR_WAIT_SECONDS = 5.0
CLEANUP_BATCH = 100
SUBJECT_LIMIT = 160
EVENT_ID_LIMIT = 128
SQLITE_MAX_INT = (1 << 63) - 1


@dataclass(frozen=True)
class NotificationPolicy:
    ttl_seconds: float = 24 * 3600
    max_attempts: int = 12
    retry_initial_seconds: float = 60.0
    retry_max_seconds: float = 3600.0
    retention_seconds: float = 7 * 86400
    max_records: int = 10_000

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            if (isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0
                    or (isinstance(value, int) and value > SQLITE_MAX_INT)
                    or (isinstance(value, float) and not math.isfinite(value))):
                raise ValueError(f"notification {item.name} must be finite, positive and within supported range")
        for name in ("max_attempts", "max_records"):
            if type(getattr(self, name)) is not int:
                raise ValueError(f"notification {name} must be an integer")
        if self.retry_initial_seconds > self.retry_max_seconds:
            raise ValueError("notification initial retry delay exceeds maximum")

    @classmethod
    def from_env(cls):
        defaults = cls()
        values = {}
        for item in fields(defaults):
            name = "EAM_NOTIFY_" + item.name.upper()
            raw = os.environ.get(name)
            try:
                default = getattr(defaults, item.name)
                values[item.name] = item.type(raw) if raw and raw.strip() else default
            except ValueError:
                raise ValueError(f"invalid {name}") from None
        return cls(**values)
