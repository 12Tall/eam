"""Explicit offline schema upgrades; never run by service startup or recovery verification."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path

from . import backup, db, schema
from .config import Settings, load_keys
from .maintenance import capture, offline


def existing_keys(settings: Settings):
    """Read preserved keys without creating/replacing missing material."""
    if not settings.db_path.is_file() or settings.db_path.is_symlink():
        raise schema.SchemaError("operation requires an existing regular database and its preserved keys")
    try:
        return load_keys(settings)
    except Exception as e:
        raise schema.SchemaError("preserved identity or KEK is missing or unreadable; no new keys were created") from e


def status(settings: Settings) -> dict:
    if not settings.db_path.exists():
        return db.inspect_path(settings.db_path, b"")
    keys = existing_keys(settings)
    return db.inspect_path(settings.db_path, keys.db_key)


def upgrade(settings: Settings, out: Path, passphrase: str) -> dict:
    """Operator must have stopped all services, including old/uncoordinated binaries.

    Lifecycle exclusivity spans preflight, the NEW fully verified recovery bundle,
    and the schema transaction. Capture's short write-pause budget is not a limit
    on this explicit offline maintenance operation. No network or service bootstrap.
    """
    if not settings.db_path.is_file():
        raise schema.SchemaError("migration requires an existing database; use init for a new installation")
    with offline(settings.data_dir):
        keys = existing_keys(settings)
        before = db.inspect_path(settings.db_path, keys.db_key)
        if before["state"] == "current":
            return {**before, "changed": False, "backup_created": False}
        if before["state"] == "empty":
            raise schema.SchemaError("database is empty; use init instead of migrating existing data")
        out = Path(out)
        if out.exists():
            raise schema.SchemaError("pre-migration backup must use a new output file")
        identity = settings.db_path.stat()
        with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as observer:
            data_version = observer.execute("PRAGMA data_version").fetchone()[0]
            # create() verifies full recovery before publication. The offline owner
            # remains exclusive even while capture releases its separate short gate.
            backup.create(settings, keys.db_key, out, passphrase, overwrite=False)
            try:
                with capture(settings.data_dir, None), closing(db._connect(settings.db_path, keys.db_key)) as conn:
                    conn.execute("PRAGMA foreign_keys=ON")
                    conn.execute("PRAGMA synchronous=FULL")
                    try:
                        conn.execute("BEGIN IMMEDIATE")
                        now = settings.db_path.stat()
                        if ((now.st_dev, now.st_ino) != (identity.st_dev, identity.st_ino)
                                or observer.execute("PRAGMA data_version").fetchone()[0] != data_version
                                or schema.inspect_connection(conn) != before):
                            raise schema.SchemaError("source changed during maintenance; keep it offline and retry with a new backup")
                        schema.check_integrity(conn)
                        report = schema.apply_pending(conn, allow_existing=True)
                        conn.commit()
                    except BaseException:
                        conn.rollback()
                        raise
            except schema.SchemaError:
                raise
            except Exception as e:
                raise schema.SchemaError("migration transaction failed; verified recovery backup retained; inspect before retrying") from e
        return {**report, "from_version": before["version"], "changed": True,
                "backup_created": True, "backup": str(out)}
