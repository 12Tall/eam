"""SQLite data model (SQLModel). All datetimes are timezone-aware UTC."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel

from .notification_policy import PENDING


def utcnow() -> datetime:
    return datetime.now(UTC)


ROLES = ("viewer", "operator", "admin")
DEVICE_STATUSES = ("pending", "active", "lost", "rejected", "retired")
OPEN_COMMAND_STATUSES = ("queued", "sent", "acked")


class User(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    password_hash: str
    role: str = "viewer"
    lang: str = "en"
    disabled: bool = False
    created_at: datetime = Field(default_factory=utcnow)
    last_login: datetime | None = None


class EnrollToken(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    label: str
    token_hash: str = Field(index=True, unique=True)
    token_hint: str
    created_by: str
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None
    max_uses: int | None = None
    uses: int = 0
    revoked: bool = False

    def usable(self, now: datetime | None = None) -> bool:
        now = now or utcnow()
        if self.revoked or (self.expires_at and self.expires_at < now):
            return False
        return self.max_uses is None or self.uses < self.max_uses


class Device(SQLModel, table=True):
    id: str = Field(primary_key=True)
    status: str = Field(default="pending", index=True)
    hostname: str = ""
    serial: str = ""
    manufacturer: str = ""
    model: str = ""
    os_name: str = ""
    sign_pub: str
    box_pub: str
    server_gen: int = 0  # server key generation this device trusts (key rotation)
    enroll_token_id: int | None = None
    created_at: datetime = Field(default_factory=utcnow)
    approved_at: datetime | None = None
    approved_by: str | None = None

    last_seq_in: int = 0
    next_seq_out: int = 1
    last_hello_ts: int = 0
    clock_skew_s: int = 0

    online: bool = False
    last_seen: datetime | None = None
    agent_version: str = ""
    capabilities: str = "{}"
    dry_run_only: bool = False
    console_user: str = ""
    public_ip: str = ""
    geo: str = ""  # "City, Region, CC"
    geo_lat: float | None = None
    geo_lon: float | None = None
    bitlocker_summary: str = ""
    inventory: str = ""
    inventory_at: datetime | None = None
    notes: str = ""

    def caps(self) -> dict[str, Any]:
        try:
            return json.loads(self.capabilities or "{}")
        except ValueError:
            return {}

    def inv(self) -> dict[str, Any]:
        try:
            return json.loads(self.inventory) if self.inventory else {}
        except ValueError:
            return {}


class InventorySnapshot(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    device_id: str = Field(index=True)
    collected_at: datetime = Field(default_factory=utcnow)
    data: str


class RecoveryKey(SQLModel, table=True):
    __table_args__ = (UniqueConstraint("device_id", "protector_id"),)
    id: int | None = Field(default=None, primary_key=True)
    device_id: str = Field(index=True)
    mount: str
    protector_id: str
    nonce: str
    ciphertext: str
    created_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    superseded_at: datetime | None = None
    destroyed_at: datetime | None = None
    reveal_count: int = 0


class Command(SQLModel, table=True):
    id: str = Field(primary_key=True)
    device_id: str = Field(index=True)
    action: str
    params: str = "{}"
    dry_run: bool = False
    status: str = Field(default="queued", index=True)
    created_by: str
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    sent_at: datetime | None = None
    acked_at: datetime | None = None
    finished_at: datetime | None = None
    attempts: int = 0
    result: str = ""

    def result_obj(self) -> dict[str, Any]:
        try:
            return json.loads(self.result) if self.result else {}
        except ValueError:
            return {}


class AuditLog(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    ts: datetime = Field(default_factory=utcnow, index=True)
    actor: str
    action: str
    target: str = ""
    detail: str = ""
    ip: str = ""


class DeviceEvent(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    device_id: str = Field(index=True)
    ts: datetime = Field(default_factory=utcnow, index=True)
    kind: str
    detail: str = ""


class Setting(SQLModel, table=True):
    key: str = Field(primary_key=True)
    value: str


class Blob(SQLModel, table=True):
    """A file stored under data/blobs/<id>, encrypted at rest (blobstore.py)."""
    id: str = Field(primary_key=True)
    kind: str = Field(index=True)  # push | update | rescue
    filename: str = ""
    size: int = 0
    sha256: str = ""
    version: str = ""  # agent builds
    device_id: str | None = None  # rescue: source device
    created_by: str = ""
    created_at: datetime = Field(default_factory=utcnow)
    deleted_at: datetime | None = None


class Transfer(SQLModel, table=True):
    """One authorised download (down) or upload (up) on the public file endpoint.

    The bearer token is HMAC(KEK, id) and is never stored; it is added to the command only when
    the command is sealed for the device (services.cmd_body)."""
    id: str = Field(primary_key=True)
    device_id: str = Field(index=True)
    command_id: str | None = Field(default=None, index=True)
    direction: str  # down | up
    blob_id: str | None = None  # down: file served; up: file created on completion
    max_bytes: int = 0  # up only
    max_uses: int = 5
    uses: int = 0
    expires_at: datetime
    created_at: datetime = Field(default_factory=utcnow)
    last_used_at: datetime | None = None
    completed_at: datetime | None = None


class NotificationOutbox(SQLModel, table=True):
    """Minimal alert content, never endpoint commands, channel secrets or confirmation codes.

    Epoch seconds are server times. Expiry and attempt limits are pinned at admission;
    retention is pinned when an event becomes terminal.
    """
    event_id: str = Field(primary_key=True)
    category: str
    subject: str
    destination: str = Field(index=True)  # opaque fingerprint including destination generation
    created_at: float
    expires_at: float
    max_attempts: int
    status: str = Field(default=PENDING, index=True)
    attempts: int = 0
    next_attempt_at: float = Field(index=True)
    lease_token: str | None = None
    lease_until: float | None = None
    terminal_at: float | None = None
    delete_after: float | None = Field(default=None, index=True)
    last_error: str = ""


class NotificationState(SQLModel, table=True):
    """One bounded aggregate row; overload does not create another growing event log."""
    id: int = Field(primary_key=True)
    overflow_count: int = 0
    last_overflow_at: float | None = None


class Rescue(SQLModel, table=True):
    """Files rescued from a device: an AES-256 password zip on file.kiwi or on this server."""
    id: int | None = Field(default=None, primary_key=True)
    device_id: str = Field(index=True)
    command_id: str = Field(index=True, unique=True)
    target: str  # filekiwi | server
    status: str = "pending"  # pending | uploaded | failed
    paths: str = "[]"
    files: int = 0
    size: int = 0
    sha256: str = ""
    blob_id: str | None = None
    secret_nonce: str = ""  # sealed {"password", "link"} (services.seal_secret)
    secret_ct: str = ""
    free_until: datetime | None = None  # file.kiwi free download window
    error: str = ""
    created_by: str = ""
    created_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    reveal_count: int = 0
