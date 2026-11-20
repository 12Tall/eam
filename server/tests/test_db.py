import sqlite3

from sqlmodel import Session, select

from eam_server.db import make_engine
from eam_server.models import AuditLog, User


def test_database_is_encrypted_at_rest(env):
    settings, keys, engine = env
    with Session(engine) as s:
        s.add(AuditLog(actor="pytest", action="very-secret-marker"))
        s.commit()
    engine.dispose()
    raw = b"".join(p.read_bytes() for p in settings.data_dir.glob("eam.db*"))
    assert b"very-secret-marker" not in raw and not raw.startswith(b"SQLite format 3")
    # wrong key cannot read it
    bad = make_engine.__globals__["_connect"](settings.db_path, b"\x00" * 32)
    try:
        bad.execute("SELECT count(*) FROM sqlite_master").fetchone()
        raise AssertionError("opened with wrong key")
    except Exception as e:  # noqa: BLE001
        assert "not a database" in str(e) or "file is not" in str(e)


def test_plaintext_database_is_migrated(tmp_path, env):
    _, keys, _ = env
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE user (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT, role TEXT, lang TEXT, "
                "disabled BOOLEAN, created_at DATETIME, last_login DATETIME)")
    con.execute("INSERT INTO user (username, password_hash, role, lang, disabled, created_at) "
                "VALUES ('legacy', 'h', 'admin', 'en', 0, '2026-01-01 00:00:00')")
    con.commit()
    con.close()
    engine = make_engine(path, keys.db_key)
    with Session(engine) as s:
        assert s.exec(select(User.username)).all() == ["legacy"]
    engine.dispose()
    assert not path.read_bytes().startswith(b"SQLite format 3")


def test_new_columns_are_added_to_existing_tables(env):
    settings, keys, engine = env
    from eam_server.db import _connect, make_engine
    conn = _connect(settings.db_path, keys.db_key)
    conn.execute("ALTER TABLE device DROP COLUMN server_gen")
    conn.execute("INSERT INTO device (id, status, hostname, serial, manufacturer, model, os_name, sign_pub, box_pub, created_at, "
                 "last_seq_in, next_seq_out, last_hello_ts, clock_skew_s, online, agent_version, capabilities, dry_run_only, "
                 "console_user, public_ip, geo, bitlocker_summary, inventory, notes) VALUES ('d1', 'active', '', '', '', '', '', "
                 "'s', 'b', '2026-01-01', 0, 1, 0, 0, 0, '', '{}', 0, '', '', '', '', '', '')")
    conn.commit()
    conn.close()
    engine2 = make_engine(settings.db_path, keys.db_key)
    from sqlmodel import Session
    from eam_server.models import Device
    with Session(engine2) as s:
        assert s.get(Device, "d1").server_gen == 0
