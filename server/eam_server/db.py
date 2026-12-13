"""SQLite database encrypted at rest with SQLCipher (AES-256, key derived from the KEK)."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import sqlcipher3
from sqlalchemy import event
from sqlalchemy.engine import Engine
from sqlmodel import Session, SQLModel, create_engine

from . import models  # noqa: F401  (register tables)
from .maintenance import mutation

log = logging.getLogger("eam.db")
_SQLITE_HEADER = b"SQLite format 3\x00"


def _connect(path: Path, key: bytes, *, readonly: bool = False) -> sqlcipher3.Connection:
    target = Path(path).resolve().as_uri() + "?mode=ro" if readonly else str(path)
    conn = sqlcipher3.connect(target, uri=readonly, check_same_thread=False, timeout=30)
    conn.execute(f"PRAGMA key = \"x'{key.hex()}'\"")  # raw 256-bit key: no per-connection KDF cost
    if readonly:
        conn.execute("PRAGMA query_only=ON")
    return conn


def _is_plaintext(path: Path) -> bool:
    if not path.exists() or path.stat().st_size < 16:
        return False
    with open(path, "rb") as f:
        return f.read(16) == _SQLITE_HEADER


def _encrypt_existing(path: Path, key: bytes) -> None:
    """One-time migration of a plaintext eam.db (v0.1) into an encrypted database."""
    tmp = path.with_suffix(".enc.tmp")
    tmp.unlink(missing_ok=True)
    src = sqlcipher3.connect(str(path))
    src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    counts = {t: src.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
    src.execute(f"ATTACH DATABASE '{tmp}' AS enc KEY \"x'{key.hex()}'\"")
    src.execute("SELECT sqlcipher_export('enc')")
    src.execute("DETACH DATABASE enc")
    src.close()
    check = _connect(tmp, key)
    for t, n in counts.items():
        if check.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] != n:
            check.close()
            tmp.unlink()
            raise RuntimeError(f"database encryption check failed for table {t}; plaintext db left untouched")
    check.close()
    for suffix in ("-wal", "-shm"):
        Path(str(path) + suffix).unlink(missing_ok=True)
    os.replace(tmp, path)
    log.warning("encrypted existing plaintext database %s (%d tables)", path, len(tables))


def make_engine(db_path: Path, key: bytes) -> Engine:
    # Includes first creation and legacy conversion; never race snapshot capture.
    with mutation(Path(db_path).parent):
        return _make_engine(db_path, key)


def _make_engine(db_path: Path, key: bytes) -> Engine:
    db_path = Path(db_path)
    if _is_plaintext(db_path):
        _encrypt_existing(db_path, key)
    # File URL -> QueuePool; the creator supplies keyed SQLCipher connections (pysqlite-compatible).
    engine = create_engine(f"sqlite:///{db_path}", creator=lambda: _connect(db_path, key))

    @event.listens_for(engine, "connect")
    def _pragmas(dbapi_conn, _):  # pragma: no cover - trivial
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    SQLModel.metadata.create_all(engine)
    _add_missing_columns(engine)
    return engine


def _add_missing_columns(engine: Engine) -> None:
    """Minimal forward migration: columns added to existing models get ALTER TABLE ADD COLUMN."""
    with engine.begin() as conn:
        for table in SQLModel.metadata.sorted_tables:
            have = {r[1] for r in conn.exec_driver_sql(f'PRAGMA table_info("{table.name}")').fetchall()}
            for column in table.columns:
                if column.name in have:
                    continue
                ddl = f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {column.type.compile(engine.dialect)}'
                default = getattr(column.default, "arg", None)
                if isinstance(default, bool):
                    ddl += f" DEFAULT {int(default)}"
                elif isinstance(default, (int, float)):
                    ddl += f" DEFAULT {default}"
                elif isinstance(default, str):
                    ddl += " DEFAULT '" + default.replace("'", "''") + "'"
                conn.exec_driver_sql(ddl)
                log.warning("database migration: added column %s.%s", table.name, column.name)


@contextmanager
def session_scope(engine: Engine) -> Iterator[Session]:
    with mutation(Path(engine.url.database).parent), Session(engine, expire_on_commit=False) as s:
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
