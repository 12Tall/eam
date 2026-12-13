"""Periodic housekeeping: keep data/ from growing without bound, without ever surprising the admin.

Runs on a timer (web lifespan) and on demand (Settings -> "Clean up now"). Two tiers:

  Always safe - no recoverable data is lost, so these run on every sweep:
    - expired transfer tokens (download/upload grants past their expiry + a day of grace)
    - blob rows already soft-deleted (deleted_at set; the file was removed when it was deleted)
    - blob files on disk with no database row and untouched for a while (aborted operations)

  Opt-in by age, because the data is a real copy that may be the only one left - off by default:
    - policy.rescue_keep_days > 0: rescue records and their server-side zips older than N days

Inventory snapshots are already capped per device (policy.snapshots_kept, applied in
services.record_inventory). Audit logs and recovery keys are the fleet's security record and are
never touched here."""

from __future__ import annotations

import logging
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func
from sqlmodel import Session, col, select

from .config import ServerKeys, Settings
from .maintenance import guard_session
from .models import Blob, Command, DeviceEvent, InventorySnapshot, Rescue, Transfer, utcnow

log = logging.getLogger("eam.housekeep")

INTERVAL_H = 24  # how often the background loop sweeps
TRANSFER_GRACE = timedelta(days=1)  # keep expired tokens this long (helps diagnosing a failed upload)
ORPHAN_GRACE = timedelta(hours=1)  # a file younger than this may be a blob mid-write (row not committed yet)
BLOB_ID_RE = re.compile(r"\A[0-9a-f]{32}\Z")  # blob ids are uuid4().hex; ignore anything else in blobs/


def _delete_blob(settings: Settings, s: Session, blob_id: str) -> None:
    (settings.blob_dir / blob_id).unlink(missing_ok=True)
    row = s.get(Blob, blob_id)
    if row is not None:
        s.delete(row)


def sweep(settings: Settings, keys: ServerKeys, s: Session, policy: dict[str, Any], now=None) -> dict[str, int]:
    """One housekeeping pass. Returns a count of what was removed (all zero if nothing was due)."""
    guard_session(s, settings.data_dir)
    now = now or utcnow()
    counts = {"transfers": 0, "rescues": 0, "rescue_blobs": 0, "soft_blobs": 0, "orphan_files": 0}

    # 1. expired transfer tokens (always safe: an expired grant can no longer be used)
    for t in s.exec(select(Transfer).where(col(Transfer.expires_at) < now - TRANSFER_GRACE)).all():
        s.delete(t)
        counts["transfers"] += 1

    # 2. opt-in: rescue records + their server-side blobs past the retention age
    keep_days = int(policy.get("rescue_keep_days", 0) or 0)
    if keep_days > 0:
        cutoff = now - timedelta(days=keep_days)
        for r in s.exec(select(Rescue).where(col(Rescue.created_at) < cutoff)).all():
            if r.blob_id:
                _delete_blob(settings, s, r.blob_id)
                counts["rescue_blobs"] += 1
            for t in s.exec(select(Transfer).where(Transfer.command_id == r.command_id)).all():
                s.delete(t)
            s.delete(r)
            counts["rescues"] += 1

    # 3. always safe: blob rows soft-deleted earlier (their file is already gone)
    for b in s.exec(select(Blob).where(col(Blob.deleted_at).is_not(None),
                                       col(Blob.deleted_at) < now - TRANSFER_GRACE)).all():
        (settings.blob_dir / b.id).unlink(missing_ok=True)
        s.delete(b)
        counts["soft_blobs"] += 1

    s.flush()

    # 4. always safe: orphan files in blobs/ with no row, old enough not to be a blob mid-write
    if settings.blob_dir.is_dir():
        known = set(s.exec(select(Blob.id)).all())
        for f in settings.blob_dir.iterdir():
            if not f.is_file() or f.name.endswith(".part") or not BLOB_ID_RE.match(f.name) or f.name in known:
                continue
            try:
                if f.stat().st_mtime > (now - ORPHAN_GRACE).timestamp():
                    continue
                f.unlink()
                counts["orphan_files"] += 1
            except OSError:
                log.warning("could not remove orphan blob file %s", f.name)
    return counts


def _dir_bytes(folder: Path) -> int:
    if not folder.is_dir():
        return 0
    return sum(f.stat().st_size for f in folder.iterdir() if f.is_file())


def stats(settings: Settings, s: Session, policy: dict[str, Any]) -> dict[str, Any]:
    """Current storage footprint, for the Settings page."""
    def n(model) -> int:
        return s.exec(select(func.count()).select_from(model)).one()

    by_kind = dict(s.exec(select(Blob.kind, func.count()).where(col(Blob.deleted_at).is_(None)).group_by(Blob.kind)).all())
    return {
        "blob_bytes": _dir_bytes(settings.blob_dir),
        "blobs": {k: by_kind.get(k, 0) for k in ("rescue", "push", "update")},
        "rescues": n(Rescue),
        "transfers": n(Transfer),
        "snapshots": n(InventorySnapshot),
        "events": n(DeviceEvent),
        "commands": n(Command),
        "rescue_keep_days": int(policy.get("rescue_keep_days", 0) or 0),
        "snapshots_kept": int(policy.get("snapshots_kept", 30)),
    }
