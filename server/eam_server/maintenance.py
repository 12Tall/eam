"""Cooperative snapshot admission for a single-host POSIX deployment.

Mutations take shared leases; snapshot capture takes an exclusive lease, then a
SQLite write reservation. Never unlink the lock file: its inode is the rendezvous
point for threads and separately launched CLI processes. Direct external writers
and network filesystems are outside this contract.
"""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import ExitStack, asynccontextmanager, contextmanager
from contextvars import ContextVar
from pathlib import Path
from threading import get_ident

LOCK_FILENAME = ".eam-maintenance.lock"
RUNTIME_LOCK_FILENAME = ".eam-runtime.lock"
NOTIFY_LOCK_FILENAME = ".eam-notify.lock"
LOCK_FILENAMES = (LOCK_FILENAME, RUNTIME_LOCK_FILENAME, NOTIFY_LOCK_FILENAME)
_OFFLINE_OWNER = ContextVar("eam_offline_owner", default=None)
POLL_SECONDS = 0.01
_SESSION_LEASES = "eam_maintenance_leases"
_SESSION_LISTENER = "eam_maintenance_listener"


class SnapshotTimeout(TimeoutError):
    pass


class MaintenanceBusy(RuntimeError):
    pass


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise SnapshotTimeout("snapshot capture timed out")
    return seconds


class _Lease:
    def __init__(self, root: Path, exclusive: bool = False, *, filename: str = LOCK_FILENAME):
        # Fail closed on unsupported platforms rather than silently dropping coordination.
        import fcntl
        self.fcntl = fcntl
        self.mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        root = Path(root).resolve()
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.fd = os.open(root / filename, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)

    def attempt(self) -> bool:
        try:
            self.fcntl.flock(self.fd, self.mode | self.fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def wait(self, deadline: float | None = None) -> None:
        while True:
            if deadline is not None:
                remaining(deadline)
            if self.attempt():
                return
            time.sleep(POLL_SECONDS if deadline is None else min(POLL_SECONDS, remaining(deadline)))

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)  # closing releases flock, including on exception/cancellation
            self.fd = None


def runtime_lease(root: Path, *, allow_offline: bool = True):
    """Shared lifecycle ownership. Offline admission fails fast, never waits on the caller."""
    owner = (str(Path(root).resolve()), os.getpid(), get_ident())
    if allow_offline and _OFFLINE_OWNER.get() == owner:
        return None  # synchronous operations belonging to the exclusive offline owner
    lease = _Lease(root, filename=RUNTIME_LOCK_FILENAME)
    try:
        if not lease.attempt():
            raise MaintenanceBusy("offline maintenance in progress; retry after maintenance completes")
        return lease
    except BaseException:
        lease.close()
        raise


@contextmanager
def runtime_use(root: Path):
    lease = runtime_lease(root)
    try:
        yield
    finally:
        if lease is not None:
            lease.close()


@contextmanager
def offline(root: Path):
    """Exclusive lifecycle ownership, held through backup verification and migration.

    Operators must stop old binaries/external writers too: they cannot be detected
    by a lock protocol they do not implement. No nested offline operation is allowed.
    """
    lease = _Lease(root, exclusive=True, filename=RUNTIME_LOCK_FILENAME)
    token = None
    try:
        if not lease.attempt():
            raise MaintenanceBusy("data directory is in use; stop services and other CLI operations first")
        token = _OFFLINE_OWNER.set((str(Path(root).resolve()), os.getpid(), get_ident()))
        yield
    finally:
        if token is not None:
            _OFFLINE_OWNER.reset(token)
        lease.close()


@contextmanager
def mutation(root: Path, *, wait: bool = True):
    with runtime_use(root):
        lease = _Lease(root)
        try:
            if wait:
                lease.wait()
            elif not lease.attempt():
                # Never wait for the file gate while holding SQLite's writer lock.
                raise MaintenanceBusy("snapshot capture in progress; retry the transaction")
            yield
        finally:
            lease.close()


@contextmanager
def notification_config_lock(root: Path):
    """Serialize config replacement and the start of delivery attempts (never HTTP).

    Callers take mutation admission first. DB users reserve their SQLite writer
    BEFORE this lock; config writers release it BEFORE starting any SQL transaction.
    """
    lease = _Lease(root, exclusive=True, filename=NOTIFY_LOCK_FILENAME)
    try:
        lease.wait()
        yield
    finally:
        lease.close()


@contextmanager
def capture(root: Path, deadline: float | None):
    with runtime_use(root):
        lease = _Lease(root, exclusive=True)
        try:
            lease.wait(deadline)
            yield
        finally:
            lease.close()


@asynccontextmanager
async def mutation_async(root: Path):
    with runtime_use(root):
        lease = _Lease(root)
        try:
            while not lease.attempt():
                await asyncio.sleep(POLL_SECONDS)
            yield
        finally:
            lease.close()


def guard_session(session, root: Path) -> None:
    """Keep file mutations protected through the owning SQL transaction's end.

    Acquire without waiting: callers needing queueing must take mutation() before
    entering their transaction. Closing/rolling back a Session also releases leases.
    """
    from sqlalchemy import event

    key = str(Path(root).resolve())
    leases = session.info.setdefault(_SESSION_LEASES, {})
    if key in leases:
        return
    lease = ExitStack()
    try:
        lease.enter_context(mutation(root, wait=False))
        if not session.in_transaction():
            session.begin()
        if not session.info.get(_SESSION_LISTENER):
            def release(s, transaction):
                if transaction.parent is None:
                    for held in s.info.pop(_SESSION_LEASES, {}).values():
                        held.close()
            event.listen(session, "after_transaction_end", release)
            session.info[_SESSION_LISTENER] = True
        leases[key] = lease
    except BaseException:
        lease.close()
        raise


class WriteGateMiddleware:
    """Wait outside the event-loop thread's SQL work; leave read-only HTTP traffic alone."""
    def __init__(self, app, root: Path, excluded_posts=()):
        self.app, self.root = app, root
        self.excluded_posts = frozenset(excluded_posts)

    async def __call__(self, scope, receive, send):
        method = scope.get("method")
        bypass = (scope["type"] != "http" or method in {"GET", "HEAD", "OPTIONS"}
                  or (method == "POST" and scope.get("path") in self.excluded_posts))
        if bypass:
            await self.app(scope, receive, send)
        else:
            async with mutation_async(self.root):
                await self.app(scope, receive, send)
