"""Versioned SQLite schema. Historical DDL is immutable, not inferred from live ORM models."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

BASELINE_VERSION = 1
HISTORY_TABLE = "eam_schema_history"
# This is the original journal shape; future changes require a new migration too.
HISTORY_DDL = f"""CREATE TABLE {HISTORY_TABLE} (
    version INTEGER PRIMARY KEY NOT NULL,
    source_version INTEGER NOT NULL,
    migration_id TEXT NOT NULL UNIQUE,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL
)"""


class SchemaError(RuntimeError):
    pass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]

    @property
    def identifier(self) -> str:
        return f"{self.version:04d}_{self.name}"

    @property
    def checksum(self) -> str:
        return hashlib.sha256(json.dumps(self.statements, separators=(",", ":")).encode()).hexdigest()


def _load(version: int, name: str) -> Migration:
    step = Migration(version, name, ())
    path = Path(__file__).with_name("schema_migrations") / (step.identifier + ".json")
    return replace(step, statements=tuple(json.loads(path.read_text())))


MIGRATIONS = (_load(BASELINE_VERSION, "eam_baseline"), _load(2, "notification_outbox"))


def current_version() -> int:
    if not MIGRATIONS or [step.version for step in MIGRATIONS] != list(range(1, len(MIGRATIONS) + 1)):
        raise SchemaError("migration registry must be contiguous and ordered")
    return MIGRATIONS[-1].version


def _objects(conn) -> tuple:
    # Include indexes, constraints (inside table SQL), views and triggers. Unexpected
    # objects or even differently declared tables are not silently accepted as a baseline.
    return tuple((kind, name, table, sql.strip() if sql else sql) for kind, name, table, sql in conn.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name"))


@lru_cache(maxsize=16)
def _expected(steps: tuple[Migration, ...], versioned: bool) -> tuple:
    conn = sqlite3.connect(":memory:")
    try:
        if versioned:
            conn.execute(HISTORY_DDL)
        for step in steps:
            for statement in step.statements:
                conn.execute(statement)
        return _objects(conn)
    finally:
        conn.close()


def inspect_connection(conn) -> dict:
    supported = current_version()
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version < 0 or version > supported:
        raise SchemaError(f"unsupported schema version {version}; this server supports up to {supported}")
    objects = _objects(conn)
    if version == 0:
        if not objects:
            state = "empty"
        elif objects == _expected(MIGRATIONS[:BASELINE_VERSION], False):
            state = "unversioned"
        else:
            raise SchemaError("unrecognised unversioned schema; preserve it for explicit compatibility review")
    else:
        if objects != _expected(MIGRATIONS[:version], True):
            raise SchemaError("database structure does not match its recorded schema version")
        records = conn.execute(
            f"SELECT version,source_version,migration_id,checksum FROM {HISTORY_TABLE} ORDER BY version").fetchall()
        expected = [(s.version, s.version - 1, s.identifier, s.checksum) for s in MIGRATIONS[:version]]
        if records != expected:
            raise SchemaError("schema migration history is incomplete or differs from the registry")
        state = "current" if version == supported else "upgrade-required"
    return {"state": state, "version": version, "supported_version": supported}


def require_current(conn) -> dict:
    report = inspect_connection(conn)
    if report["state"] != "current":
        raise SchemaError("database requires explicit offline migration; stop services and run migrate with a new backup")
    return report


def check_integrity(conn) -> None:
    if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise SchemaError("database integrity check failed")
    if conn.execute("PRAGMA foreign_key_check").fetchall():
        raise SchemaError("database foreign-key check failed")


def apply_pending(conn, *, allow_existing: bool) -> dict:
    """Apply within the caller's explicit transaction; never commits or guesses missing columns.

    The unversioned transition recognises the exact c4ac0bb complete encrypted
    application schema. It only adds the version journal; older partial schemas
    and plaintext imports are deliberately not guessed into that baseline.
    """
    if not conn.in_transaction:
        raise SchemaError("migration requires an explicit transaction")
    before = inspect_connection(conn)
    state, start = before["state"], before["version"]
    if state == "current":
        return before
    if state != "empty" and not allow_existing:
        raise SchemaError("existing database requires explicit offline migration")
    if start == 0:
        conn.execute(HISTORY_DDL)
    for step in MIGRATIONS[start:]:
        if not (state == "unversioned" and step.version == BASELINE_VERSION):
            for statement in step.statements:
                # execute(), not executescript(): SQLite DDL and the journal stay
                # in the same transaction, including an interrupted multi-step upgrade.
                conn.execute(statement)
        conn.execute(f"INSERT INTO {HISTORY_TABLE} VALUES (?,?,?,?,?)", (
            step.version, step.version - 1, step.identifier, step.checksum, datetime.now(UTC).isoformat()))
        conn.execute(f"PRAGMA user_version={step.version}")
        inspect_connection(conn)
    check_integrity(conn)
    return require_current(conn)
