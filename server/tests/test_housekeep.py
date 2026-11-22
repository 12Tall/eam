"""Storage housekeeping: safe cleanups always run; rescue retention is opt-in."""

import io
import os
import uuid
from datetime import timedelta

from sqlmodel import Session, select

from eam_server import blobstore
from eam_server import housekeep
from eam_server import services as svc
from eam_server.models import Blob, Device, Rescue, Transfer, utcnow


def _device(s: Session) -> str:
    dev = Device(id="d" * 24, sign_pub="x", box_pub="y", status="active", hostname="PC-01")
    s.add(dev)
    return dev.id


def _rescue_blob(settings, keys, s: Session, created_at) -> tuple[str, int]:
    bid = uuid.uuid4().hex
    size, sha = blobstore.write_bytes(settings.blob_dir / bid, keys.kek, bid, b"zip" * 5000)
    s.add(Blob(id=bid, kind="rescue", filename="r.zip", size=size, sha256=sha, created_at=created_at))
    r = Rescue(device_id="d" * 24, command_id=uuid.uuid4().hex, target="server", status="uploaded",
               blob_id=bid, created_at=created_at)
    s.add(r)
    s.flush()
    return bid, r.id


def test_safe_cleanups_always_run_but_rescues_are_kept(env):
    settings, keys, engine = env
    now = utcnow()
    with Session(engine, expire_on_commit=False) as s:
        _device(s)
        bid, rid = _rescue_blob(settings, keys, s, now - timedelta(days=100))
        # an expired transfer token (past expiry + grace) and a still-valid one
        s.add(Transfer(id="t_old", device_id="d" * 24, direction="down", expires_at=now - timedelta(days=3), max_uses=5))
        s.add(Transfer(id="t_new", device_id="d" * 24, direction="down", expires_at=now + timedelta(days=3), max_uses=5))
        # a soft-deleted blob row whose file is already gone
        s.add(Blob(id="softblob", kind="push", filename="x", deleted_at=now - timedelta(days=3)))
        s.commit()

    # an orphan file in blobs/ with no row, aged past the write-race grace
    orphan = settings.blob_dir / uuid.uuid4().hex
    orphan.write_bytes(b"leftover")
    old = (now - timedelta(hours=2)).timestamp()
    os.utime(orphan, (old, old))
    # a fresh orphan (could be a blob mid-write) must be left alone
    fresh = settings.blob_dir / uuid.uuid4().hex
    fresh.write_bytes(b"in flight")

    with Session(engine, expire_on_commit=False) as s:
        counts = housekeep.sweep(settings, keys, s, svc.get_policy(s), now=now)
        s.commit()

    assert counts == {"transfers": 1, "rescues": 0, "rescue_blobs": 0, "soft_blobs": 1, "orphan_files": 1}
    assert not orphan.exists() and fresh.exists()
    with Session(engine) as s:
        assert s.get(Transfer, "t_old") is None and s.get(Transfer, "t_new") is not None
        assert s.get(Blob, "softblob") is None
        assert s.get(Rescue, rid) is not None and s.get(Blob, bid) is not None  # rescue untouched (keep=0)
    assert (settings.blob_dir / bid).exists()


def test_rescue_retention_deletes_old_rescues_and_blobs(env):
    settings, keys, engine = env
    now = utcnow()
    with Session(engine, expire_on_commit=False) as s:
        _device(s)
        old_bid, old_rid = _rescue_blob(settings, keys, s, now - timedelta(days=40))
        new_bid, new_rid = _rescue_blob(settings, keys, s, now - timedelta(days=5))
        # a transfer tied to the old rescue's command should go with it
        old_cmd = s.get(Rescue, old_rid).command_id
        s.add(Transfer(id="t_rescue", device_id="d" * 24, command_id=old_cmd, direction="up",
                       expires_at=now + timedelta(days=1), max_uses=5))
        svc.set_policy(s, {"rescue_keep_days": 30})
        s.commit()

    with Session(engine, expire_on_commit=False) as s:
        counts = housekeep.sweep(settings, keys, s, svc.get_policy(s), now=now)
        s.commit()

    assert counts["rescues"] == 1 and counts["rescue_blobs"] == 1
    with Session(engine) as s:
        assert s.get(Rescue, old_rid) is None and s.get(Blob, old_bid) is None
        assert s.get(Transfer, "t_rescue") is None
        assert s.get(Rescue, new_rid) is not None and s.get(Blob, new_bid) is not None
    assert not (settings.blob_dir / old_bid).exists() and (settings.blob_dir / new_bid).exists()


def test_set_policy_merges_partial_updates(env):
    _, _, engine = env
    with Session(engine, expire_on_commit=False) as s:
        svc.set_policy(s, {"heartbeat_s": 123})
        svc.set_policy(s, {"rescue_keep_days": 14})  # must not reset heartbeat_s
        pol = svc.get_policy(s)
    assert pol["heartbeat_s"] == 123 and pol["rescue_keep_days"] == 14 and pol["snapshots_kept"] == 30


def test_stats_reports_footprint(env):
    settings, keys, engine = env
    with Session(engine, expire_on_commit=False) as s:
        _device(s)
        _rescue_blob(settings, keys, s, utcnow())
        svc.store_blob(settings, keys, s, io.BytesIO(b"push" * 100), kind="push", filename="p.bin", actor="pytest")
        st = housekeep.stats(settings, s, svc.get_policy(s))
    assert st["rescues"] == 1 and st["blobs"]["rescue"] == 1 and st["blobs"]["push"] == 1
    assert st["blob_bytes"] > 0 and st["snapshots_kept"] == 30 and st["rescue_keep_days"] == 0
