"""Snapshot coordination under synthetic threads/processes; never uses live data."""

import asyncio
import errno
import io
import os
import select
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager

import httpx
import pytest
from fastapi import FastAPI
from sqlmodel import Session

from eam_server import backup, maintenance, notify
from eam_server import services as svc
from eam_server.config import DEFAULT_SNAPSHOT_TIMEOUT_S, Settings, load_keys, rotate_keys
from eam_server.db import _connect
from eam_server.models import Blob, utcnow

PASSPHRASE = "synthetic snapshot coordination passphrase"
PAYLOAD = b"synthetic immutable blob" * 100


@pytest.fixture
def blob(env):
    settings, keys, engine = env
    with Session(engine) as s:
        item = svc.store_blob(settings, keys, s, io.BytesIO(PAYLOAD), kind="push", filename="test.bin", actor="pytest")
        identifier = item.id
        s.commit()
    return identifier


def assert_no_scratch(settings, out):
    assert not list(settings.data_dir.glob(backup.SNAPSHOT_STAGE_PREFIX + "*"))
    assert not list(out.parent.glob(f".{out.name}.*.part"))


def test_capture_timeout_retains_previous_backup_and_releases_admission(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "saved.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    previous = out.read_bytes()
    settings.backup_snapshot_timeout_s = 0.05
    with maintenance.mutation(settings.data_dir):
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(backup.create, settings, keys.db_key, out, PASSPHRASE)
            with pytest.raises(backup.BackupError, match="timed out"):
                future.result(timeout=5)
    assert out.read_bytes() == previous
    assert_no_scratch(settings, out)
    with maintenance.capture(settings.data_dir, time.monotonic() + 1):
        pass


def test_inflight_file_transaction_must_commit_or_rollback_before_capture(env, tmp_path):
    settings, keys, engine = env
    settings.backup_snapshot_timeout_s = 0.05
    out = tmp_path / "saved.eamb"
    with Session(engine) as s:
        svc.store_blob(settings, keys, s, io.BytesIO(PAYLOAD), kind="push", filename="test.bin", actor="pytest")
        with pytest.raises(backup.BackupError, match="timed out"):
            backup.create(settings, keys.db_key, out, PASSPHRASE)
        s.rollback()
    settings.backup_snapshot_timeout_s = DEFAULT_SNAPSHOT_TIMEOUT_S
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert backup.check_recovery(out, PASSPHRASE)["active_blobs_verified"] == 0
    assert_no_scratch(settings, out)


def test_reads_continue_and_sql_writes_wait_during_capture(env, tmp_path, monkeypatch):
    settings, keys, _ = env
    reached, release, writer_entered, written = (threading.Event() for _ in range(4))
    original = backup._db_snapshot

    def checkpoint(*args):
        result = original(*args)
        reached.set()
        assert release.wait(5), "test did not release capture"
        return result

    def write_row():
        with closing(_connect(settings.db_path, keys.db_key)) as conn:
            writer_entered.set()
            conn.execute("INSERT INTO setting(key,value) VALUES (?,?)", ("after-capture", "synthetic"))
            conn.commit()
            written.set()

    monkeypatch.setattr(backup, "_db_snapshot", checkpoint)
    out = tmp_path / "saved.eamb"
    with ThreadPoolExecutor(max_workers=2) as pool:
        snapshot = pool.submit(backup.create, settings, keys.db_key, out, PASSPHRASE)
        try:
            assert reached.wait(5)
            writer = pool.submit(write_row)
            assert writer_entered.wait(5)
            assert not written.wait(0.05)
            with closing(_connect(settings.db_path, keys.db_key, readonly=True)) as conn:
                assert conn.execute("SELECT count(*) FROM setting").fetchone()[0] == 0
        finally:
            release.set()
        manifest = snapshot.result(timeout=10)
        writer.result(timeout=5)
    assert written.is_set()
    assert manifest["tables"]["setting"] == 0
    assert manifest["snapshot_mode"] == "coordinated-v1"
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]


def test_pinned_snapshot_survives_live_delete_rotation_and_config_change(env, blob, tmp_path, monkeypatch):
    settings, keys, engine = env
    old_cfg = notify.save(settings, {"enabled": True, "server": "https://notify.example.invalid", "channel": "before"})
    original = backup._pack

    def mutate_after_capture(stage, manifest, buf):
        # Fails immediately if compression is still inside the exclusive capture window.
        with maintenance.mutation(settings.data_dir, wait=False):
            rotate_keys(settings, keys)
            notify.save(settings, {**old_cfg, "channel": "after"})
            with Session(engine) as s:
                item = s.get(Blob, blob)
                item.deleted_at = utcnow()
                s.add(item)
                s.commit()
            (settings.blob_dir / blob).unlink()
        assert (stage / "blobs" / blob).exists()  # pinned inode survives unlink
        original(stage, manifest, buf)

    monkeypatch.setattr(backup, "_pack", mutate_after_capture)
    out = tmp_path / "saved.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert backup.check_recovery(out, PASSPHRASE)["active_blobs_verified"] == 1
    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    assert notify.load(restored) == old_cfg
    assert load_keys(restored).gen == 0 and keys.gen == 1
    assert_no_scratch(settings, out)


@pytest.mark.parametrize("fault", ["late_capture", "link_unavailable", "damaged_blob", "missing_blob"])
def test_failure_never_publishes_candidate_or_removes_previous_backup(env, blob, tmp_path, monkeypatch, fault):
    settings, keys, _ = env
    out = tmp_path / "saved.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    previous = out.read_bytes()
    if fault == "late_capture":
        original = backup._db_snapshot
        settings.backup_snapshot_timeout_s = 0.05

        def slow_capture(*args):
            result = original(*args)
            time.sleep(0.06)
            return result
        monkeypatch.setattr(backup, "_db_snapshot", slow_capture)
    elif fault == "link_unavailable":
        def unavailable(*args, **kwargs):
            raise OSError(errno.EXDEV, "synthetic cross-filesystem test")
        monkeypatch.setattr(backup.os, "link", unavailable)
    elif fault == "damaged_blob":
        path = settings.blob_dir / blob
        damaged = bytearray(path.read_bytes())
        damaged[-1] ^= 1
        path.write_bytes(damaged)
    else:
        (settings.blob_dir / blob).unlink()
    with pytest.raises(backup.BackupError):
        backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert out.read_bytes() == previous
    assert backup.check_recovery(out, PASSPHRASE)["active_blobs_verified"] == 1
    assert_no_scratch(settings, out)
    with maintenance.capture(settings.data_dir, time.monotonic() + 1):
        pass


def test_encryption_and_verification_are_outside_pause(env, tmp_path, monkeypatch):
    settings, keys, _ = env
    encrypt, check = backup._encrypt, backup.check_recovery
    phases = []

    def checked_encrypt(*args):
        with maintenance.mutation(settings.data_dir, wait=False):
            phases.append("encrypt")
            return encrypt(*args)

    def checked_verify(*args, **kwargs):
        with maintenance.mutation(settings.data_dir, wait=False):
            phases.append("verify")
            return check(*args, **kwargs)

    monkeypatch.setattr(backup, "_encrypt", checked_encrypt)
    monkeypatch.setattr(backup, "check_recovery", checked_verify)
    backup.create(settings, keys.db_key, tmp_path / "saved.eamb", PASSPHRASE)
    assert phases == ["encrypt", "verify"]


def test_gate_is_shared_with_separately_launched_processes(tmp_path):
    code = """
import sys,time
from pathlib import Path
from eam_server.maintenance import capture, SnapshotTimeout
try:
    with capture(Path(sys.argv[1]), time.monotonic()+0.1):
        print('acquired')
except SnapshotTimeout:
    print('timed-out')
"""
    with maintenance.mutation(tmp_path):
        result = subprocess.run([sys.executable, "-c", code, str(tmp_path)], capture_output=True, text=True, timeout=5, check=True)
        assert result.stdout.strip() == "timed-out"
    result = subprocess.run([sys.executable, "-c", code, str(tmp_path)], capture_output=True, text=True, timeout=5, check=True)
    assert result.stdout.strip() == "acquired"
    assert (tmp_path / maintenance.LOCK_FILENAME).stat().st_mode & 0o777 == 0o600


def test_cli_rotation_waits_for_snapshot_admission(env):
    settings, _, _ = env
    code = """
from eam_server import __main__ as cli, maintenance
original = maintenance._Lease.wait
def announce(self, deadline=None):
    print('admission', flush=True)
    return original(self, deadline)
maintenance._Lease.wait = announce
raise SystemExit(cli.main(['rotate-keys']))
"""
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("EAM_")}
    child_env.update(EAM_DATA_DIR=str(settings.data_dir), EAM_MQTT_ENABLED="0", EAM_ENDPOINT_ENABLED="0")
    before = settings.keys_path.read_bytes()
    child = None
    try:
        with maintenance.capture(settings.data_dir, time.monotonic() + 1):
            child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, env=child_env)
            assert select.select([child.stdout], [], [], 5)[0]
            assert child.stdout.readline().strip() == "admission"
            assert child.poll() is None
            assert settings.keys_path.read_bytes() == before
        child.communicate(timeout=10)
        assert child.returncode == 0
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            child.communicate(timeout=5)
    assert load_keys(settings).gen == 1


def test_terminated_writer_releases_process_lease(tmp_path):
    code = """
import sys
from pathlib import Path
from eam_server.maintenance import mutation
with mutation(Path(sys.argv[1])):
    print('ready', flush=True)
    sys.stdin.read(1)
"""
    child = subprocess.Popen([sys.executable, "-c", code, str(tmp_path)], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline().strip() == "ready"
        with pytest.raises(maintenance.SnapshotTimeout):
            with maintenance.capture(tmp_path, time.monotonic() + 0.05):
                pass
    finally:
        child.terminate()
        child.communicate(timeout=5)
    with maintenance.capture(tmp_path, time.monotonic() + 1):
        pass


def test_http_read_remains_available_and_cancelled_writer_does_not_leak(tmp_path):
    app = FastAPI()
    writes = []

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/write")
    def write():
        writes.append(True)
        return {"ok": True}

    app.add_middleware(maintenance.WriteGateMiddleware, root=tmp_path)

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as client:
            with maintenance.capture(tmp_path, time.monotonic() + 1):
                pending = asyncio.create_task(client.post("/write"))
                await asyncio.sleep(0.02)
                response = await asyncio.wait_for(client.get("/health"), 2)
                assert response.status_code == 200 and not writes
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
            assert (await client.post("/write")).status_code == 200
        assert len(writes) == 1
    asyncio.run(scenario())
    with maintenance.capture(tmp_path, time.monotonic() + 1):
        pass


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "invalid"])
def test_invalid_timeout_configuration_is_rejected(monkeypatch, value):
    monkeypatch.setenv("EAM_BACKUP_SNAPSHOT_TIMEOUT_S", value)
    with pytest.raises(ValueError):
        Settings()


def test_timeout_default_has_one_runtime_source(monkeypatch):
    monkeypatch.setenv("EAM_BACKUP_SNAPSHOT_TIMEOUT_S", "")
    assert Settings().backup_snapshot_timeout_s == DEFAULT_SNAPSHOT_TIMEOUT_S
    monkeypatch.setenv("EAM_BACKUP_SNAPSHOT_TIMEOUT_S", "0.25")
    assert Settings().backup_snapshot_timeout_s == 0.25


@pytest.mark.parametrize("operation", ["backup", "export"])
@pytest.mark.parametrize("kind", ["configuration", "database", "blob"])
def test_output_cannot_overwrite_managed_state(env, operation, kind):
    settings, keys, _ = env
    target = {"configuration": settings.keys_path, "database": settings.db_path,
              "blob": settings.blob_dir / "synthetic-file"}[kind]
    if kind == "blob":
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(b"synthetic stored content")
    before = target.read_bytes()
    with pytest.raises(backup.BackupError, match="output must not replace"):
        if operation == "backup":
            backup.create(settings, keys.db_key, target, PASSPHRASE)
        else:
            backup.export_plain_db(settings, keys.db_key, target)
    assert target.read_bytes() == before


def test_staging_cleanup_failure_does_not_publish(env, tmp_path, monkeypatch):
    settings, keys, _ = env
    out = tmp_path / "saved.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    previous = out.read_bytes()
    original = backup.tempfile.TemporaryDirectory

    @contextmanager
    def failing_cleanup(*args, **kwargs):
        with original(*args, **kwargs) as directory:
            yield directory
        if kwargs.get("prefix") == backup.SNAPSHOT_STAGE_PREFIX:
            raise OSError("synthetic staging cleanup failure")

    monkeypatch.setattr(backup.tempfile, "TemporaryDirectory", failing_cleanup)
    with pytest.raises(backup.BackupError):
        backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert out.read_bytes() == previous
    assert_no_scratch(settings, out)


def test_optional_export_failure_does_not_prune_previous_backup(env, tmp_path, monkeypatch):
    settings, keys, _ = env
    settings.backup_dir = str(tmp_path / "backups")
    settings.backup_passphrase = PASSPHRASE
    settings.backup_keep = 1
    first = backup.scheduled(settings, keys.db_key)
    previous = first.read_bytes()
    settings.backup_plain_db = str(tmp_path / "inspection.db")

    def fail_export(*args):
        raise backup.BackupError("synthetic export failure")

    monkeypatch.setattr(backup, "export_plain_db", fail_export)
    with pytest.raises(backup.BackupError):
        backup.scheduled(settings, keys.db_key)
    assert first.read_bytes() == previous


def test_real_ui_health_is_readable_during_capture(env):
    from eam_server.web import create_app
    settings, keys, engine = env
    app = create_app(settings, keys, engine)

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://test") as client:
            with maintenance.capture(settings.data_dir, time.monotonic() + 1):
                response = await asyncio.wait_for(client.get("/healthz"), 2)
                assert response.status_code == 200
    asyncio.run(scenario())
