"""SQLCipher database: fresh creation is versioned; existing schemas are never guessed on startup."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from weakref import finalize

import sqlcipher3
from sqlalchemy.engine import Engine
from sqlmodel import Session, create_engine

from . import models, schema  # noqa: F401 (register ORM tables, but never create_all on startup)
from .maintenance import mutation, runtime_lease

_SQLITE_HEADER = b"SQLite format 3\x00"


def _close_managed(connection, lease):
    try:
        connection.close()
    finally:
        lease.close()


class _ManagedCursor:
    """Keep the Python connection owner alive, including through cursor.connection."""
    def __init__(self, cursor, owner):
        self._cursor, self._owner = cursor, owner

    def __getattr__(self, name):
        value = getattr(self._cursor, name)
        if callable(value) and getattr(value, "__self__", None) is self._cursor:
            return lambda *args, **kwargs: getattr(self._cursor, name)(*args, **kwargs)
        return value

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._cursor, name, value)

    @property
    def connection(self):
        return self._owner

    def execute(self, *args, **kwargs):
        self._cursor.execute(*args, **kwargs)
        return self

    def executemany(self, *args, **kwargs):
        self._cursor.executemany(*args, **kwargs)
        return self

    def executescript(self, *args, **kwargs):
        self._cursor.executescript(*args, **kwargs)
        return self

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._cursor)


class _ManagedConnection:
    """Own a native connection, without subclassing its C-level GC/destructor hooks.

    The finalizer holds the native resource strongly and closes it BEFORE releasing
    its lease. Cursors retain this owner. Explicit close is idempotent. Pool disposal
    does not bypass checked-out connections, and abandoned Python cycles can be reclaimed.
    """
    def __init__(self, connection, lease):
        self._connection = connection
        self._finalizer = finalize(self, _close_managed, connection, lease)

    def __getattr__(self, name):
        value = getattr(self._connection, name)
        if callable(value) and getattr(value, "__self__", None) is self._connection:
            return lambda *args, **kwargs: getattr(self._connection, name)(*args, **kwargs)
        return value

    def __setattr__(self, name, value):
        if name.startswith("_"):
            object.__setattr__(self, name, value)
        else:
            setattr(self._connection, name, value)

    def close(self):
        self._finalizer()

    def cursor(self, *args, **kwargs):
        return _ManagedCursor(self._connection.cursor(*args, **kwargs), self)

    def execute(self, *args, **kwargs):
        return self.cursor().execute(*args, **kwargs)

    def executemany(self, *args, **kwargs):
        return self.cursor().executemany(*args, **kwargs)

    def executescript(self, *args, **kwargs):
        return self.cursor().executescript(*args, **kwargs)

    def __enter__(self):
        self._connection.__enter__()
        return self

    def __exit__(self, *args):
        return self._connection.__exit__(*args)


def _connect(path: Path, key: bytes, *, readonly: bool = False, managed: bool = False):
    target = Path(path).resolve().as_uri() + "?mode=ro" if readonly else str(path)
    if readonly and managed:
        raise ValueError("managed application connections use filesystem paths")
    lease, conn = None, None
    try:
        if managed:
            lease = runtime_lease(Path(path).parent, allow_offline=False)
            if not Path(path).is_file() or Path(path).is_symlink():
                raise schema.SchemaError("database unavailable; refusing to create a replacement on reconnect")
        conn = sqlcipher3.connect(target, uri=readonly, check_same_thread=False, timeout=30)
        if managed:
            conn = _ManagedConnection(conn, lease)
            lease = None  # ownership transferred to the Python wrapper
        conn.execute(f"PRAGMA key = \"x'{key.hex()}'\"")  # raw 256-bit key: no per-connection KDF cost
        if readonly:
            conn.execute("PRAGMA query_only=ON")
        return conn
    except BaseException:
        try:
            if conn is not None:
                conn.close()
        finally:
            if lease is not None:
                lease.close()
        raise


def _is_plaintext(path: Path) -> bool:
    if not path.exists() or path.stat().st_size < len(_SQLITE_HEADER):
        return False
    with open(path, "rb") as f:
        return f.read(len(_SQLITE_HEADER)) == _SQLITE_HEADER


def inspect_path(path: Path, key: bytes) -> dict:
    """Read-only structure/version inspection; no keys, database or tables are created."""
    path = Path(path)
    if path.is_symlink():
        raise schema.SchemaError("database must be a regular, non-symlink file")
    if not path.exists():
        return {"state": "missing", "version": None, "supported_version": schema.current_version()}
    if not path.is_file():
        raise schema.SchemaError("database must be a regular, non-symlink file")
    if _is_plaintext(path):
        raise schema.SchemaError("plaintext database requires a separately reviewed import; automatic conversion is disabled")
    try:
        with closing(_connect(path, key, readonly=True)) as conn:
            conn.execute("BEGIN")
            return schema.inspect_connection(conn)
    except schema.SchemaError:
        raise
    except Exception as e:
        raise schema.SchemaError("database could not be inspected; check the preserved key, database and journal files") from e


def make_engine(db_path: Path, key: bytes) -> Engine:
    db_path = Path(db_path).absolute()
    with mutation(db_path.parent):
        report = inspect_path(db_path, key)
        if report["state"] in {"missing", "empty"}:
            # SQLite serialises concurrent fresh creators; recheck inside the transaction.
            with closing(_connect(db_path, key)) as conn:
                try:
                    conn.execute("PRAGMA synchronous=FULL")
                    conn.execute("BEGIN IMMEDIATE")
                    schema.apply_pending(conn, allow_existing=False)
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
        elif report["state"] != "current":
            raise schema.SchemaError("database requires explicit offline migration; startup did not modify its schema")

        def creator():
            conn = _connect(db_path, key, managed=True)
            try:
                # Revalidate on each physical connection: a disposed pool can reconnect
                # later, but must not reuse a stale schema after offline maintenance.
                schema.require_current(conn)
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA foreign_keys=ON")
                return conn
            except BaseException:
                conn.close()
                raise

        return create_engine(f"sqlite:///{db_path}", creator=creator)


@contextmanager
def session_scope(engine: Engine) -> Iterator[Session]:
    with mutation(Path(engine.url.database).parent), Session(engine, expire_on_commit=False) as s:
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
