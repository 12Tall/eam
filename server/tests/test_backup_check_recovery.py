"""Offline recovery checks: synthetic data only, no services or network."""

import base64
import hashlib
import io
import json
import os
import socket
from contextlib import closing
from pathlib import Path

import pytest
import sqlcipher3
from sqlmodel import Session

from eam_server import __main__ as cli
from eam_server import backup, db
from eam_server import services as svc
from eam_server.models import Blob

PASSPHRASE = "synthetic offline recovery passphrase"
PAYLOAD = b"synthetic recovery content, never printed" * 100


@pytest.fixture
def stored_blob(env):
    settings, keys, engine = env
    with Session(engine) as s:
        blob = svc.store_blob(settings, keys, s, io.BytesIO(PAYLOAD), kind="push",
                              filename="synthetic-private-filename.bin", actor="pytest")
        blob_id = blob.id
        s.commit()
    return blob_id


@pytest.fixture
def offline_guard(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("offline check attempted startup, migration or network")

    monkeypatch.setattr(cli, "_bootstrap", forbidden)
    monkeypatch.setattr(cli, "_serve", forbidden)
    monkeypatch.setattr(db, "make_engine", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


@pytest.fixture
def recovery_temps(monkeypatch):
    original = backup.tempfile.TemporaryDirectory
    paths = []

    def tracked(*args, **kwargs):
        temp = original(*args, **kwargs)
        if kwargs.get("prefix") == "eam-recovery-":
            paths.append(Path(temp.name))
        return temp

    monkeypatch.setattr(backup.tempfile, "TemporaryDirectory", tracked)
    return paths


def fingerprint(folder):
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob("*") if p.is_file()}


def test_offline_check_verifies_db_and_active_blob_without_touching_source(
        env, stored_blob, tmp_path, offline_guard, recovery_temps):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    manifest = backup.create(settings, keys.db_key, out, PASSPHRASE)
    before = fingerprint(settings.data_dir)
    report = backup.check_recovery(out, PASSPHRASE)
    assert report == {"archive_verified": True, "database_verified": True,
                      "tables_checked": len(manifest["tables"]), "rows_checked": sum(manifest["tables"].values()),
                      "active_blobs_verified": 1, "blob_bytes_verified": len(PAYLOAD)}
    assert fingerprint(settings.data_dir) == before
    assert recovery_temps and all(not p.exists() for p in recovery_temps)
    text = json.dumps(report)
    assert stored_blob not in text and "synthetic-private" not in text and "tenant" not in text


def test_archived_key_is_used_even_if_host_has_another_key(env, tmp_path, monkeypatch):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    other_key = base64.b64encode(b"\x88" * 32).decode()
    monkeypatch.setenv("EAM_KEK", other_key)
    assert backup.check_recovery(out, PASSPHRASE, external_kek=other_key)["database_verified"]


@pytest.mark.parametrize("external", ["missing", "wrong", "original", "original_with_whitespace"])
def test_excluded_kek_requires_the_original_external_key(env, tmp_path, monkeypatch, recovery_temps, external):
    settings, keys, _ = env
    key = base64.b64encode(keys.kek).decode()
    monkeypatch.setenv("EAM_KEK", key)
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE, include_kek=False)
    # The library does not implicitly consume the caller's environment key.
    supplied = {"missing": None, "wrong": base64.b64encode(b"\x88" * 32).decode(),
                "original": key, "original_with_whitespace": "  " + key + "\n"}[external]
    if external.startswith("original"):
        assert backup.check_recovery(out, PASSPHRASE, external_kek=supplied)["database_verified"]
    else:
        with pytest.raises(backup.BackupError) as exc:
            backup.check_recovery(out, PASSPHRASE, external_kek=supplied)
        assert key not in str(exc.value) and (supplied is None or supplied not in str(exc.value))
    assert recovery_temps and all(not p.exists() for p in recovery_temps)


@pytest.mark.parametrize("fault", ["missing_blob", "damaged_blob", "wrong_size", "wrong_hash", "manifest_count"])
def test_offline_check_rejects_unusable_but_decryptable_snapshots(
        env, stored_blob, tmp_path, monkeypatch, recovery_temps, fault):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    original_restore = backup.restore

    def restore_with_fault(restored, *args, **kwargs):
        manifest = original_restore(restored, *args, **kwargs)
        path = restored.blob_dir / stored_blob
        if fault == "missing_blob":
            path.unlink()
        elif fault == "damaged_blob":
            contents = bytearray(path.read_bytes())
            contents[-1] ^= 1
            path.write_bytes(contents)
        elif fault in {"wrong_size", "wrong_hash"}:
            with closing(db._connect(restored.db_path, keys.db_key)) as conn:
                if fault == "wrong_size":
                    conn.execute("UPDATE blob SET size=size+1 WHERE id=?", (stored_blob,))
                else:
                    conn.execute("UPDATE blob SET sha256=? WHERE id=?", ("0" * 64, stored_blob))
                conn.commit()
        else:
            manifest["tables"]["blob"] += 1
        return manifest

    # Inject a restore-boundary fault: the coordinated producer now refuses to
    # publish unusable input, but offline verification must still detect defects.
    monkeypatch.setattr(backup, "restore", restore_with_fault)
    assert backup.verify(out, PASSPHRASE)["files"]
    with pytest.raises(backup.BackupError) as exc:
        backup.check_recovery(out, PASSPHRASE)
    assert stored_blob not in str(exc.value)
    assert str(settings.data_dir) not in str(exc.value)
    assert recovery_temps and all(not p.exists() for p in recovery_temps)


def test_soft_deleted_missing_blob_is_not_required(env, stored_blob, tmp_path):
    settings, keys, engine = env
    from eam_server.models import utcnow
    with Session(engine) as s:
        blob = s.get(Blob, stored_blob)
        blob.deleted_at = utcnow()
        s.add(blob)
        s.commit()
    (settings.blob_dir / stored_blob).unlink()
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert backup.check_recovery(out, PASSPHRASE)["active_blobs_verified"] == 0


def test_readonly_database_connection_does_not_create_or_write(env, tmp_path):
    settings, keys, _ = env
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT count(*) FROM user").fetchone()[0] == 0
        with pytest.raises(sqlcipher3.DatabaseError):
            conn.execute("CREATE TABLE offline_check_must_not_write (id INTEGER)")
    missing = tmp_path / "missing.db"
    with pytest.raises(sqlcipher3.DatabaseError):
        db._connect(missing, keys.db_key, readonly=True)
    assert not missing.exists()


@pytest.mark.parametrize("mode", ["--verify", "--check-recovery"])
def test_cli_checks_do_not_bootstrap_or_touch_configured_data_dir(
        env, stored_blob, tmp_path, monkeypatch, capsys, offline_guard, mode):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    configured = tmp_path / "must-not-create"
    monkeypatch.setenv("EAM_DATA_DIR", str(configured))
    monkeypatch.setenv("EAM_BACKUP_PASSPHRASE", PASSPHRASE)
    monkeypatch.setenv("EAM_MQTT_ENABLED", "1")
    monkeypatch.setenv("EAM_ENDPOINT_ENABLED", "1")
    previous_umask = os.umask(0o077)
    try:
        assert cli.main(["backup", mode, str(out)]) == 0
    finally:
        os.umask(previous_umask)
    text = capsys.readouterr().out
    assert PASSPHRASE not in text and stored_blob not in text and "synthetic-private" not in text
    assert not configured.exists()
    if mode == "--check-recovery":
        assert json.loads(text)["active_blobs_verified"] == 1
    else:
        assert "ok:" in text


def test_cli_recovery_failure_is_sanitised_and_cleans_up(
        env, tmp_path, monkeypatch, capsys, offline_guard, recovery_temps):
    settings, keys, _ = env
    out = tmp_path / "snapshot.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    wrong = "different synthetic test passphrase"
    monkeypatch.setenv("EAM_BACKUP_PASSPHRASE", wrong)
    previous_umask = os.umask(0o077)
    try:
        assert cli.main(["backup", "--check-recovery", str(out)]) == 1
    finally:
        os.umask(previous_umask)
    captured = capsys.readouterr()
    assert not captured.out
    assert "error:" in captured.err
    assert wrong not in captured.err and str(out) not in captured.err
    assert recovery_temps and all(not p.exists() for p in recovery_temps)


def test_cli_rejects_ambiguous_backup_modes_before_bootstrap(offline_guard):
    with pytest.raises(SystemExit) as exc:
        cli.main(["backup", "--verify", "unused.eamb", "--check-recovery", "unused.eamb"])
    assert exc.value.code == 2
