"""Encrypted backup / restore round trip."""

import io
import os

import pytest
from sqlmodel import Session, select

from eam_server import backup
from eam_server import services as svc
from eam_server.config import Settings, load_keys
from eam_server.db import make_engine
from eam_server.models import Blob


def test_backup_restore_round_trip(env, tmp_path, monkeypatch):
    settings, keys, engine = env
    with Session(engine) as s:
        svc.create_token(s, "t1", "pytest", 30, None)
        svc.store_blob(settings, keys, s, io.BytesIO(b"payload" * 1000), kind="push", filename="a.bin", actor="pytest")
        s.commit()
    out = tmp_path / "b.eamb"
    with pytest.raises(backup.BackupError):
        backup.create(settings, keys.db_key, out, "short")
    m = backup.create(settings, keys.db_key, out, "correct horse battery staple")
    raw = out.read_bytes()
    assert raw.startswith(backup.MAGIC) and b"sign_seed" not in raw and b"payload" not in raw
    assert m["tables"]["enrolltoken"] == 1 and any(f.startswith("blobs/") for f in m["files"])
    with pytest.raises(backup.BackupError, match="wrong passphrase"):
        backup.verify(out, "not the passphrase!!")
    assert backup.verify(out, "correct horse battery staple")["tables"] == m["tables"]

    # restore into an empty data dir and use it
    target = tmp_path / "restored"
    monkeypatch.setenv("EAM_DATA_DIR", str(target))
    s2 = Settings()
    backup.restore(s2, out, "correct horse battery staple")
    with pytest.raises(backup.BackupError, match="already contains"):
        backup.restore(s2, out, "correct horse battery staple")
    keys2 = load_keys(s2)
    assert keys2.tenant == keys.tenant and keys2.kek == keys.kek
    eng2 = make_engine(s2.db_path, keys2.db_key)
    with Session(eng2) as s:
        blob = s.exec(select(Blob)).one()
    from eam_server.blobstore import read_blob
    assert b"".join(read_blob(s2.blob_dir / blob.id, keys2.kek, blob.id)) == b"payload" * 1000
    assert oct(os.stat(s2.keys_path).st_mode & 0o777) == "0o600"


def test_backup_damage_detected(env, tmp_path):
    settings, keys, engine = env
    out = tmp_path / "b.eamb"
    backup.create(settings, keys.db_key, out, "correct horse battery staple")
    raw = bytearray(out.read_bytes())
    raw[-5] ^= 1
    out.write_bytes(bytes(raw))
    with pytest.raises(backup.BackupError):
        backup.verify(out, "correct horse battery staple")



def test_scheduled_backup_and_prune(env, tmp_path, monkeypatch):
    settings, keys, engine = env
    monkeypatch.setenv("EAM_BACKUP_DIR", str(tmp_path / "bk"))
    monkeypatch.setenv("EAM_BACKUP_PASSPHRASE", "a long enough passphrase")
    monkeypatch.setenv("EAM_BACKUP_KEEP", "3")
    from eam_server.config import Settings
    settings = Settings()
    outs = []
    for i in range(4):
        import time
        out = backup.scheduled(settings, keys.db_key)
        outs.append(out)
        # distinct timestamps/names
        out.rename(out.with_name(f"eam-backup-2026010{i}-000000.eamb"))
    backup.prune(tmp_path / "bk", settings.backup_keep)
    kept = sorted((tmp_path / "bk").glob("eam-backup-*.eamb"))
    assert len(kept) == 3 and backup.verify(kept[-1], "a long enough passphrase")["tables"]
    st = backup.status(settings)
    assert st["configured"] and st["ready"] and st["keep"] == 3 and len(st["files"]) == 3


def test_export_plain_db(env):
    settings, keys, engine = env
    with Session(engine) as s:
        svc.create_token(s, "t1", "pytest", 30, None)
        s.commit()
    out = settings.data_dir / "plain.db"
    counts = backup.export_plain_db(settings, keys.db_key, out)
    assert counts.get("enrolltoken") == 1
    # a REAL plaintext SQLite file: opens with the stdlib sqlite3, no SQLCipher key needed
    import sqlite3
    con = sqlite3.connect(str(out))
    assert con.execute("SELECT count(*) FROM enrolltoken").fetchone()[0] == 1
    con.close()
    assert out.read_bytes()[:16] == b"SQLite format 3\x00"  # plaintext header
    assert oct(out.stat().st_mode)[-3:] == "600"


def test_scheduled_also_writes_plain_db(env, tmp_path):
    settings, keys, engine = env
    settings.backup_dir = str(tmp_path / "bk")
    settings.backup_passphrase = "a long enough passphrase"
    settings.backup_plain_db = str(tmp_path / "plain.db")
    backup.scheduled(settings, keys.db_key)
    plain = tmp_path / "plain.db"
    assert plain.exists() and plain.read_bytes()[:16] == b"SQLite format 3\x00"
    assert backup.status(settings)["plain_db"] == str(plain)
