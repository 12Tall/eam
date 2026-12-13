"""Versioning and offline maintenance tests; all data and processes are synthetic."""

import asyncio
import gc
import json
import os
import select
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from weakref import ref

import pytest
from sqlmodel import SQLModel, create_engine

from eam_server import __main__ as cli
from eam_server import backup, blobstore, db, maintenance, migrate, schema
from eam_server.config import Settings, init_keys, load_keys

PASSPHRASE = "synthetic schema migration passphrase"
BASELINE_CHECKSUM = "9fdc99a8ecf9bbf59752dc06bf3b9355053051ca2c9607d8d0910dc451149490"


@pytest.fixture
def legacy(tmp_path, monkeypatch):
    root = tmp_path / "source"
    monkeypatch.setenv("EAM_DATA_DIR", str(root))
    monkeypatch.setenv("EAM_MQTT_ENABLED", "0")
    monkeypatch.setenv("EAM_PUBLIC_IP_DETECT", "0")
    monkeypatch.setenv("EAM_UPNP", "0")
    monkeypatch.delenv("EAM_KEK", raising=False)
    settings = Settings()
    init_keys(settings)
    keys = load_keys(settings)
    with closing(db._connect(settings.db_path, keys.db_key)) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        for statement in schema.MIGRATIONS[0].statements:
            conn.execute(statement)
        conn.execute("INSERT INTO user(username,password_hash,role,lang,disabled,created_at) VALUES (?,?,?,?,?,?)",
                     ("synthetic-user", "synthetic-hash", "admin", "en", 0, "2026-01-01 00:00:00"))
        conn.commit()
    return settings, keys


def version(settings, keys):
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        return conn.execute("PRAGMA user_version").fetchone()[0]


def test_frozen_baseline_and_current_orm_agree():
    assert schema.MIGRATIONS[0].checksum == BASELINE_CHECKSUM
    engine = create_engine("sqlite:///:memory:")
    try:
        SQLModel.metadata.create_all(engine)
        with engine.connect() as conn:
            assert schema._objects(conn.connection.driver_connection) == schema._expected(schema.MIGRATIONS, False)
    finally:
        engine.dispose()


def test_fresh_creation_records_version_and_repeated_startup_is_readonly(env):
    settings, keys, engine = env
    report = db.inspect_path(settings.db_path, keys.db_key)
    assert report == {"state": "current", "version": schema.current_version(), "supported_version": schema.current_version()}
    before = settings.db_path.read_bytes()
    engine2 = db.make_engine(settings.db_path, keys.db_key)
    assert settings.db_path.read_bytes() == before
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute(f"SELECT source_version,migration_id,checksum FROM {schema.HISTORY_TABLE} ORDER BY version").fetchall() == [
            (s.version - 1, s.identifier, s.checksum) for s in schema.MIGRATIONS]
    engine.dispose()
    engine2.dispose()


def test_unversioned_startup_requires_explicit_upgrade_without_modifying_data(legacy, monkeypatch, capsys):
    settings, keys = legacy
    before = {p.name: p.read_bytes() for p in (settings.db_path, settings.keys_path, settings.kek_path)}
    assert migrate.status(settings)["state"] == "unversioned"
    monkeypatch.setattr(cli, "init_keys", lambda *_: pytest.fail("existing data attempted key creation"))
    monkeypatch.setattr(schema, "apply_pending", lambda *a, **k: pytest.fail("startup attempted migration"))
    assert cli.main(["info"]) == 1
    assert "offline migration" in capsys.readouterr().err
    assert before == {p.name: p.read_bytes() for p in (settings.db_path, settings.keys_path, settings.kek_path)}
    assert version(settings, keys) == 0


def test_adoption_preserves_rows_and_creates_pre_migration_recovery_bundle(legacy, tmp_path):
    settings, keys = legacy
    out = tmp_path / "before.eamb"
    report = migrate.upgrade(settings, out, PASSPHRASE)
    assert report["changed"] and report["from_version"] == 0 and report["version"] == schema.current_version()
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT username,role FROM user").fetchall() == [("synthetic-user", "admin")]
    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    assert migrate.status(restored)["state"] == "unversioned"  # not a post-migration snapshot
    before = out.read_bytes()
    again = migrate.upgrade(settings, out, PASSPHRASE)
    assert not again["changed"] and not again["backup_created"] and out.read_bytes() == before
    engine = db.make_engine(settings.db_path, keys.db_key)
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT count(*) FROM user").scalar() == 1
    engine.dispose()


def test_adoption_preserves_active_blob_and_verifies_it_in_pre_migration_backup(legacy, tmp_path):
    settings, keys = legacy
    identifier, payload = "c" * 32, b"synthetic preserved blob content"
    size, digest = blobstore.write_bytes(settings.blob_dir / identifier, keys.kek, identifier, payload)
    with closing(db._connect(settings.db_path, keys.db_key)) as conn:
        conn.execute("INSERT INTO blob(id,kind,filename,size,sha256,version,device_id,created_by,created_at,deleted_at) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (identifier, "push", "synthetic.bin", size, digest, "", None, "pytest", "2026-01-01 00:00:00", None))
        conn.commit()
    out = tmp_path / "before.eamb"
    migrate.upgrade(settings, out, PASSPHRASE)
    assert backup.check_recovery(out, PASSPHRASE)["active_blobs_verified"] == 1
    assert b"".join(blobstore.read_blob(settings.blob_dir / identifier, keys.kek, identifier)) == payload


@pytest.mark.parametrize("fault", ["missing_column", "extra_table", "missing_index"])
def test_unknown_baseline_is_rejected_before_backup_or_schema_writes(legacy, tmp_path, monkeypatch, fault):
    settings, keys = legacy
    with closing(db._connect(settings.db_path, keys.db_key)) as conn:
        if fault == "missing_column":
            conn.execute("ALTER TABLE device DROP COLUMN server_gen")
        elif fault == "extra_table":
            conn.execute("CREATE TABLE unexpected (value TEXT)")
        else:
            conn.execute("DROP INDEX ix_user_username")
        conn.commit()
    before = settings.db_path.read_bytes()
    monkeypatch.setattr(backup, "create", lambda *a, **k: pytest.fail("unknown source attempted backup/upgrade"))
    with pytest.raises(schema.SchemaError, match="unrecognised"):
        migrate.upgrade(settings, tmp_path / "unused.eamb", PASSPHRASE)
    assert settings.db_path.read_bytes() == before
    assert version(settings, keys) == 0


def test_future_version_refused_before_admin_initialisation_or_service_start(env, monkeypatch, capsys):
    settings, keys, _ = env
    with closing(db._connect(settings.db_path, keys.db_key)) as conn:
        conn.execute(f"PRAGMA user_version={schema.current_version() + 1}")
        conn.commit()
    before = settings.db_path.read_bytes()
    monkeypatch.setenv("EAM_ADMIN_USER", "must-not-create")
    monkeypatch.setenv("EAM_ADMIN_PASSWORD", "synthetic unused administrator password")
    monkeypatch.setattr(cli, "init_keys", lambda *_: pytest.fail("future schema attempted key initialisation"))
    monkeypatch.setattr(cli, "_serve", lambda *_: pytest.fail("future schema started services"))
    assert cli.main(["serve"]) == 1
    assert "unsupported schema version" in capsys.readouterr().err
    assert settings.db_path.read_bytes() == before
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT count(*) FROM user").fetchone()[0] == 0


@pytest.mark.parametrize("field", ["checksum", "migration_id", "source_version"])
def test_corrupted_migration_history_is_rejected(env, field):
    settings, keys, _ = env
    with closing(db._connect(settings.db_path, keys.db_key)) as conn:
        value = 99 if field == "source_version" else "synthetic-invalid"
        conn.execute(f"UPDATE {schema.HISTORY_TABLE} SET {field}=? WHERE version=?", (value, schema.BASELINE_VERSION))
        conn.commit()
    before = settings.db_path.read_bytes()
    with pytest.raises(schema.SchemaError, match="history"):
        db.make_engine(settings.db_path, keys.db_key)
    assert settings.db_path.read_bytes() == before


@pytest.mark.parametrize("missing", ["keys.json", "kek.key"])
def test_existing_database_never_generates_replacement_keys(env, monkeypatch, capsys, missing):
    settings, keys, _ = env
    (settings.data_dir / missing).unlink()
    before = settings.db_path.read_bytes()
    monkeypatch.setattr(cli, "init_keys", lambda *_: pytest.fail("replacement keys would strand existing data"))
    assert cli.main(["init"]) == 1
    assert "no new keys" in capsys.readouterr().err
    assert not (settings.data_dir / missing).exists()
    assert settings.db_path.read_bytes() == before


def test_backup_failure_never_starts_migration(legacy, tmp_path, monkeypatch):
    settings, keys = legacy
    before = settings.db_path.read_bytes()

    def fail_check(*args, **kwargs):
        raise backup.BackupError("synthetic recovery verification failure")

    monkeypatch.setattr(backup, "check_recovery", fail_check)
    monkeypatch.setattr(schema, "apply_pending", lambda *a, **k: pytest.fail("unverified backup permitted migration"))
    out = tmp_path / "failed.eamb"
    with pytest.raises(backup.BackupError):
        migrate.upgrade(settings, out, PASSPHRASE)
    assert not out.exists() and settings.db_path.read_bytes() == before
    with maintenance.runtime_use(settings.data_dir):
        pass


def test_existing_backup_is_never_overwritten(legacy, tmp_path):
    settings, keys = legacy
    out = tmp_path / "preserve.eamb"
    out.write_bytes(b"synthetic existing recovery artifact")
    before = out.read_bytes()
    with pytest.raises(schema.SchemaError, match="new output"):
        migrate.upgrade(settings, out, PASSPHRASE)
    assert out.read_bytes() == before and version(settings, keys) == 0


def test_source_commit_during_backup_aborts_upgrade(legacy, tmp_path, monkeypatch):
    settings, keys = legacy
    original = backup.create

    def external_commit(*args, **kwargs):
        result = original(*args, **kwargs)
        # Deliberate raw-connection fault injection, bypassing cooperative admission.
        with closing(db._connect(settings.db_path, keys.db_key)) as conn:
            conn.execute("UPDATE user SET role='viewer'")
            conn.commit()
        return result

    monkeypatch.setattr(backup, "create", external_commit)
    out = tmp_path / "before.eamb"
    with pytest.raises(schema.SchemaError, match="source changed"):
        migrate.upgrade(settings, out, PASSPHRASE)
    assert version(settings, keys) == 0
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]


def test_failure_after_ddl_rolls_back_version_history_and_allows_explicit_retry(legacy, tmp_path, monkeypatch):
    settings, keys = legacy
    original = schema.apply_pending

    def fail_after_ddl(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("synthetic interruption before commit")

    out = tmp_path / "before.eamb"
    with monkeypatch.context() as patch:
        patch.setattr(schema, "apply_pending", fail_after_ddl)
        with pytest.raises(schema.SchemaError, match="transaction failed"):
            migrate.upgrade(settings, out, PASSPHRASE)
    assert db.inspect_path(settings.db_path, keys.db_key)["state"] == "unversioned"
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]
    assert migrate.upgrade(settings, tmp_path / "retry.eamb", PASSPHRASE)["changed"]


def test_ordered_upgrade_and_multi_step_failure_are_transactional(env, tmp_path, monkeypatch):
    settings, keys, engine = env
    engine.dispose()
    original_steps = schema.MIGRATIONS
    start = schema.current_version()
    second = schema.Migration(start + 1, "synthetic_second", ("CREATE TABLE second_step (id INTEGER PRIMARY KEY)",))
    third = schema.Migration(start + 2, "synthetic_failure", ("CREATE TABLE partial_step (id INTEGER)", "INSERT INTO absent_table VALUES (1)"))
    monkeypatch.setattr(schema, "MIGRATIONS", (*original_steps, second, third))
    with pytest.raises(schema.SchemaError, match="transaction failed"):
        migrate.upgrade(settings, tmp_path / "before-failure.eamb", PASSPHRASE)
    assert version(settings, keys) == start
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name IN ('second_step','partial_step')").fetchall() == []
        assert conn.execute(f"SELECT version FROM {schema.HISTORY_TABLE} ORDER BY version").fetchall() == [(s.version,) for s in original_steps]
    monkeypatch.setattr(schema, "MIGRATIONS", (*original_steps, second))
    assert migrate.upgrade(settings, tmp_path / "before-success.eamb", PASSPHRASE)["version"] == second.version
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute(f"SELECT version,source_version FROM {schema.HISTORY_TABLE} ORDER BY version").fetchall() == [
            (s.version, s.version - 1) for s in schema.MIGRATIONS]


def test_managed_owner_cycles_close_native_connection_before_releasing_lease(env):
    settings, keys, _ = env
    for _ in range(20):
        owner = db._connect(settings.db_path, keys.db_key, managed=True)
        native = owner._connection
        weak = ref(owner)
        owner._cycle = [owner]  # only Python ownership cycles, not C-extension subclass hooks
        del owner
        gc.collect()
        assert weak() is None
        with pytest.raises(db.sqlcipher3.ProgrammingError):
            native.execute("SELECT 1")
        with maintenance.offline(settings.data_dir):
            pass


def test_cursor_and_bound_methods_keep_the_managed_connection_alive(env):
    settings, keys, _ = env
    owner = db._connect(settings.db_path, keys.db_key, managed=True)
    weak = ref(owner)
    cursor = owner.execute("SELECT 1 UNION ALL SELECT 2")
    assert cursor.connection is owner
    read = cursor.fetchone
    del owner, cursor
    gc.collect()
    assert weak() is not None and read() == (1,)
    with pytest.raises(maintenance.MaintenanceBusy):
        with maintenance.offline(settings.data_dir):
            pass
    del read
    gc.collect()
    assert weak() is None
    with maintenance.offline(settings.data_dir):
        pass


def test_native_connection_open_failure_releases_admission(env, monkeypatch):
    settings, keys, _ = env

    def fail_open(*args, **kwargs):
        raise OSError("synthetic native connection open failure")

    monkeypatch.setattr(db.sqlcipher3, "connect", fail_open)
    for _ in range(10):
        with pytest.raises(OSError):
            db._connect(settings.db_path, keys.db_key, managed=True)
        gc.collect()
        with maintenance.offline(settings.data_dir):
            pass


def test_pool_and_checked_out_connections_block_offline_ownership_until_closed(env):
    settings, _, engine = env
    conn = engine.connect()
    engine.dispose()  # must not release the checked-out physical connection's lease
    with pytest.raises(maintenance.MaintenanceBusy):
        with maintenance.offline(settings.data_dir):
            pass
    conn.close()
    gc.collect()
    with maintenance.offline(settings.data_dir):
        pass
    with engine.connect():  # reuse after disposal obtains a new lease
        pass
    with pytest.raises(maintenance.MaintenanceBusy):
        with maintenance.offline(settings.data_dir):
            pass
    engine.dispose()
    with maintenance.offline(settings.data_dir):
        pass


def test_reconnecting_old_engine_checks_version_and_releases_failed_connection(env):
    settings, keys, engine = env
    with engine.connect():
        pass
    engine.dispose()
    with maintenance.offline(settings.data_dir), closing(db._connect(settings.db_path, keys.db_key)) as conn:
        conn.execute(f"PRAGMA user_version={schema.current_version() + 1}")
        conn.commit()
    with pytest.raises(schema.SchemaError, match="unsupported"):
        engine.connect()
    with maintenance.offline(settings.data_dir):
        pass


def test_missing_database_in_existing_data_directory_is_not_reinitialised(env, monkeypatch, capsys):
    settings, _, engine = env
    engine.dispose()
    settings.db_path.unlink()
    before = settings.keys_path.read_bytes()
    monkeypatch.setattr(cli, "_serve", lambda *_: pytest.fail("missing database started services"))
    assert cli.main(["serve"]) == 1
    assert "recovery review" in capsys.readouterr().err
    assert settings.keys_path.read_bytes() == before and not settings.db_path.exists()


def test_pool_reconnect_does_not_recreate_a_missing_database(env):
    settings, _, engine = env
    with engine.connect():
        pass
    engine.dispose()
    settings.db_path.unlink()
    with pytest.raises(schema.SchemaError, match="replacement"):
        engine.connect()
    assert not settings.db_path.exists()
    with maintenance.offline(settings.data_dir):
        pass


def test_cli_idle_server_ownership_blocks_migration(env, tmp_path):
    settings, _, _ = env
    code = """
import sys
from eam_server import __main__ as cli
async def idle(*args):
    print('IDLE', flush=True)
    sys.stdin.read(1)
cli._serve = idle
raise SystemExit(cli.main(['serve']))
"""
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("EAM_")}
    child_env.update(EAM_DATA_DIR=str(settings.data_dir), EAM_MQTT_ENABLED="0", EAM_ENDPOINT_ENABLED="0")
    child = subprocess.Popen([sys.executable, "-c", code], env=child_env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([child.stdout], [], [], 5)[0]
        assert child.stdout.readline().strip() == "IDLE"
        with pytest.raises(maintenance.MaintenanceBusy, match="in use"):
            migrate.upgrade(settings, tmp_path / "unused.eamb", PASSPHRASE)
    finally:
        child.terminate()
        child.communicate(timeout=5)
    with maintenance.offline(settings.data_dir):
        pass


def test_cli_status_backup_and_migration_do_not_bootstrap(legacy, tmp_path, monkeypatch, capsys):
    settings, keys = legacy
    monkeypatch.setenv("EAM_BACKUP_PASSPHRASE", PASSPHRASE)
    monkeypatch.setattr(cli, "_bootstrap", lambda *_: pytest.fail("offline command bootstrapped services"))
    assert cli.main(["db-status"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "unversioned"
    assert cli.main(["backup", "--out", str(tmp_path / "manual.eamb")]) == 0
    capsys.readouterr()
    assert version(settings, keys) == 0
    assert cli.main(["migrate", "--offline", "--backup", str(tmp_path / "before.eamb")]) == 0
    assert json.loads(capsys.readouterr().out)["changed"]


def test_cli_migrate_requires_offline_acknowledgement(tmp_path, monkeypatch):
    monkeypatch.setenv("EAM_DATA_DIR", str(tmp_path / "absent"))
    with pytest.raises(SystemExit) as error:
        cli.main(["migrate", "--backup", str(tmp_path / "unused.eamb")])
    assert error.value.code == 2
    assert not (tmp_path / "absent").exists()


def test_cli_fresh_init_and_bootstrap_failure_release_pooled_connections(tmp_path, monkeypatch, capsys):
    root = tmp_path / "fresh"
    monkeypatch.setenv("EAM_DATA_DIR", str(root))
    monkeypatch.delenv("EAM_KEK", raising=False)
    monkeypatch.setenv("EAM_ADMIN_USER", "synthetic-admin")
    monkeypatch.setenv("EAM_ADMIN_PASSWORD", "synthetic administrator password")

    def failed_audit(*args, **kwargs):
        raise RuntimeError("synthetic bootstrap failure")

    with monkeypatch.context() as patch:
        patch.setattr(cli.svc, "audit", failed_audit)
        with pytest.raises(RuntimeError):
            cli.main(["init"])
    with maintenance.offline(root):
        pass
    assert cli.main(["init"]) == 0
    capsys.readouterr()
    assert migrate.status(Settings())["state"] == "current"
    with maintenance.offline(root):
        pass


def test_atomic_backup_publication_will_not_clobber_a_racing_file(legacy, tmp_path, monkeypatch):
    settings, keys = legacy
    out = tmp_path / "before.eamb"
    original = backup.os.link
    marker = b"another synthetic artifact"

    def publish_race(source, destination, *args, **kwargs):
        if Path(destination) == out:
            out.write_bytes(marker)
        return original(source, destination, *args, **kwargs)

    monkeypatch.setattr(backup.os, "link", publish_race)
    with pytest.raises(backup.BackupError):
        migrate.upgrade(settings, out, PASSPHRASE)
    assert out.read_bytes() == marker and version(settings, keys) == 0
    assert not list(tmp_path.glob(f".{out.name}.*.part"))


def test_fresh_creation_failure_is_atomic_and_can_retry(tmp_path, monkeypatch):
    path = tmp_path / "fresh.db"
    key = b"s" * 32  # synthetic raw SQLCipher key, never used outside this fixture
    original = schema.apply_pending

    def fail_after_ddl(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("synthetic initialisation failure")

    with monkeypatch.context() as patch:
        patch.setattr(schema, "apply_pending", fail_after_ddl)
        with pytest.raises(RuntimeError):
            db.make_engine(path, key)
    assert db.inspect_path(path, key)["state"] == "empty"
    engine = db.make_engine(path, key)
    assert db.inspect_path(path, key)["state"] == "current"
    engine.dispose()


def test_process_termination_before_migration_commit_preserves_baseline(legacy, tmp_path):
    settings, keys = legacy
    out = tmp_path / "before-kill.eamb"
    code = """
import os,sys
from pathlib import Path
from eam_server import migrate,schema
from eam_server.config import Settings
original=schema.apply_pending
def pause_before_commit(*args, **kwargs):
    result=original(*args, **kwargs)
    print('UNCOMMITTED', flush=True)
    sys.stdin.read(1)
    return result
schema.apply_pending=pause_before_commit
migrate.upgrade(Settings(), Path(sys.argv[1]), os.environ['EAM_BACKUP_PASSPHRASE'])
"""
    child_env = {k: v for k, v in os.environ.items() if not k.startswith("EAM_")}
    child_env.update(EAM_DATA_DIR=str(settings.data_dir), EAM_BACKUP_PASSPHRASE=PASSPHRASE)
    child = subprocess.Popen([sys.executable, "-c", code, str(out)], env=child_env, stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([child.stdout], [], [], 10)[0]
        assert child.stdout.readline().strip() == "UNCOMMITTED"
    finally:
        child.kill()
        child.communicate(timeout=5)
    assert db.inspect_path(settings.db_path, keys.db_key)["state"] == "unversioned"
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]
    with maintenance.offline(settings.data_dir), maintenance.capture(settings.data_dir, None):
        pass


def test_async_thread_cannot_inherit_offline_write_permission(legacy):
    settings, _ = legacy

    def other_thread():
        with maintenance.mutation(settings.data_dir):
            pytest.fail("another thread inherited exclusive-owner permission")

    async def scenario():
        with maintenance.offline(settings.data_dir):
            with pytest.raises(maintenance.MaintenanceBusy):
                await asyncio.to_thread(other_thread)
    asyncio.run(scenario())


def test_restore_refuses_live_connections_even_with_force(env, tmp_path):
    settings, keys, engine = env
    out = tmp_path / "before.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    before = settings.keys_path.read_bytes()
    with engine.connect():
        with pytest.raises(maintenance.MaintenanceBusy):
            backup.restore(settings, out, PASSPHRASE, force=True)
    assert settings.keys_path.read_bytes() == before
    engine.dispose()


def test_plain_inspection_export_keeps_schema_version(env, tmp_path):
    settings, keys, _ = env
    out = tmp_path / "inspection.db"
    backup.export_plain_db(settings, keys.db_key, out)
    with closing(sqlite3.connect(out)) as conn:
        assert schema.inspect_connection(conn)["state"] == "current"


def test_status_of_missing_directory_does_not_create_it(tmp_path, monkeypatch, capsys):
    root = tmp_path / "absent"
    monkeypatch.setenv("EAM_DATA_DIR", str(root))
    assert cli.main(["db-status"]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "missing"
    assert not root.exists()
