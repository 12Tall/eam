"""Transactional operational alerts. This is NOT the MQTT/endpoint command queue.

Only admitted rows have durable, at-least-once attempts. Full queues deliberately
lose new notifications (with a transactional aggregate counter), not business data.
No SQL transaction or configuration lock is held across network I/O.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import math
import random
import secrets
import ssl
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import httpx

from . import identity, notify
from .db import session_scope
from .maintenance import guard_session, notification_config_lock
from .notification_policy import (
    ACTIVE, CANCELLED, CLEANUP_BATCH, DELIVERED, ERROR_WAIT_SECONDS, EVENT_ID_LIMIT,
    EXPIRED, FAILED, HTTP_TIMEOUT_S, LEASED, LEASE_SECONDS, PENDING, POLL_SECONDS,
    SQLITE_MAX_INT, STATE_ID, STATUSES, SUBJECT_LIMIT, TERMINAL,
)

log = logging.getLogger("eam.outbox")
# Fixed copy only: never persist arbitrary device event details or command output.
EVENTS = {
    "lost_online": ("Lost device online", "Connected.", "urgent", "rotating_light"),
    "tamper": ("Tamper alert", "Device integrity alert recorded.", "high", "warning"),
    "self_locked": ("Device self-locked", "Device reported an offline self-lock.", "high", "lock"),
    "erase_complete": ("Device wiped", "Crypto-erase completion reported.", "urgent", "fire"),
    "reset_started": ("Device wiped", "Factory reset start reported.", "urgent", "fire"),
    "backup_failed": ("Backup failed", "Scheduled server backup failed; inspect local diagnostics.", "high", "warning"),
}


def event_id(source: str) -> str:
    return hashlib.sha256(source.encode()).hexdigest()


def _reserve(s, settings):
    if Path(s.get_bind().url.database).resolve() != settings.db_path.resolve():
        raise ValueError("notification session belongs to a different data directory")
    guard_session(s, settings.data_dir)
    conn = s.connection()
    # Acquire the SQLite writer before reading capacity/config/leases. This also
    # serializes independent processes; a SELECT followed by INSERT would race.
    conn.exec_driver_sql("INSERT INTO notificationstate(id,overflow_count) VALUES (?,0) "
                         "ON CONFLICT(id) DO UPDATE SET id=excluded.id", (STATE_ID,))
    s.flush()
    return conn


def enqueue(s, settings, identifier: str, category: str, subject: str = "", *, occurred_at=None) -> str:
    """Join the caller's business transaction. Never commits, spawns a sender or copies secrets."""
    if category not in EVENTS or not identifier or len(identifier) > EVENT_ID_LIMIT:
        raise ValueError("invalid notification event identity/category")
    now = time.time() if occurred_at is None else float(occurred_at)
    if not math.isfinite(now):
        raise ValueError("invalid notification event time")
    conn = _reserve(s, settings)
    with notification_config_lock(settings.data_dir):
        try:
            cfg = notify.read_config(settings)
        except notify.NotifyConfigError:
            log.warning("notification enqueue skipped: configuration unavailable")
            return "unavailable"
        # Preserve off-by-default behavior: disabled periods do not accumulate new alerts.
        if not cfg["enabled"] or not cfg["channel"]:
            return "disabled"
        if conn.exec_driver_sql("SELECT 1 FROM notificationoutbox WHERE event_id=?", (identifier,)).first():
            return "duplicate"
        policy = settings.notification_policy
        if conn.exec_driver_sql("SELECT count(*) FROM notificationoutbox").scalar_one() >= policy.max_records:
            conn.exec_driver_sql("UPDATE notificationstate SET overflow_count=CASE WHEN overflow_count>=? THEN ? "
                                 "ELSE overflow_count+1 END,last_overflow_at=? WHERE id=?",
                                 (SQLITE_MAX_INT, SQLITE_MAX_INT, now, STATE_ID))
            return "overflow"
        # Hostname/ID only. No free-form descriptions, URLs or control characters.
        subject = "".join(c if c.isalnum() or c in "._-" else "_" for c in str(subject)[:SUBJECT_LIMIT])
        conn.exec_driver_sql("INSERT INTO notificationoutbox "
            "(event_id,category,subject,destination,created_at,expires_at,max_attempts,status,attempts,next_attempt_at,last_error) "
            "VALUES (?,?,?,?,?,?,?,?,0,?,'')", (
                identifier, category, subject, notify.destination(cfg), now, now + policy.ttl_seconds,
                policy.max_attempts, PENDING, now))
        return "queued"


def record_backup_failure(engine, settings, occurred_at):
    """Non-DB source: a process crash before this commit can still lose the event."""
    with session_scope(engine) as s:
        return enqueue(s, settings, secrets.token_hex(16), "backup_failed", occurred_at=occurred_at)


def _terminal(conn, where, params, status, now, policy, error=""):
    return conn.exec_driver_sql(
        "UPDATE notificationoutbox SET status=?,terminal_at=?,delete_after=?,last_error=?,lease_token=NULL,lease_until=NULL "
        "WHERE " + where, (status, now, now + policy.retention_seconds, error, *params)).rowcount


def _reconcile(conn, cfg, now, policy):
    eligible = "(status=? OR (status=? AND lease_until<=?))"
    args = (PENDING, LEASED, now)
    # Active in-flight leases can still finish. No new old-destination attempts are admitted.
    if cfg["channel"]:  # missing config pauses delivery; it is not an explicit rotation
        _terminal(conn, eligible + " AND destination!=?", (*args, notify.destination(cfg)),
                  CANCELLED, now, policy, "destination_changed")
    _terminal(conn, eligible + " AND expires_at<=?", (*args, now), EXPIRED, now, policy, "expired")
    _terminal(conn, eligible + " AND attempts>=max_attempts", args, FAILED, now, policy, "attempts_exhausted")
    conn.exec_driver_sql("UPDATE notificationoutbox SET status=?,lease_token=NULL,lease_until=NULL "
                         "WHERE status=? AND lease_until<=?", (PENDING, LEASED, now))
    placeholders = ",".join("?" for _ in TERMINAL)
    conn.exec_driver_sql(f"DELETE FROM notificationoutbox WHERE event_id IN (SELECT event_id FROM notificationoutbox "
        f"WHERE status IN ({placeholders}) AND delete_after<=? AND expires_at<=? ORDER BY delete_after LIMIT ?)",
        (*TERMINAL, now, now, CLEANUP_BATCH))


def reconcile(s, settings, *, now=None):
    conn = _reserve(s, settings)
    with notification_config_lock(settings.data_dir):
        _reconcile(conn, notify.read_config(settings), time.time() if now is None else now, settings.notification_policy)


def retry_delay(policy, attempt: int, *, jitter=None) -> float:
    # Finite positive floats reach the cap in a bounded number of doublings,
    # even when a large attempt limit is configured; never construct huge powers.
    delay, remaining = policy.retry_initial_seconds, max(0, attempt - 1)
    while remaining and delay < policy.retry_max_seconds:
        delay = min(delay * 2, policy.retry_max_seconds)
        remaining -= 1
    # Equal jitter keeps a positive lower bound; never exceed the configured cap.
    fraction = random.random() if jitter is None else max(0.0, min(float(jitter), 1.0))
    return min(delay, policy.retry_max_seconds) * (0.5 + fraction / 2)


@dataclass(frozen=True)
class Attempt:
    event_id: str
    token: str
    destination: str
    category: str
    subject: str
    created_at: float
    attempt: int
    # Secret target is ephemeral, never repr/logged or persisted.
    target: str = field(repr=False)


def claim(engine, settings, *, now=None) -> Attempt | None:
    with session_scope(engine) as s:
        conn = _reserve(s, settings)
        with notification_config_lock(settings.data_dir):
            cfg = notify.read_config(settings)
            # Lock/DB admission can wait: expiry must use the time AFTER admission.
            now = time.time() if now is None else now
            _reconcile(conn, cfg, now, settings.notification_policy)
            if not cfg["enabled"] or not cfg["channel"]:
                return None
            # One in-flight attempt per data root, even if a second worker is started.
            if conn.exec_driver_sql("SELECT 1 FROM notificationoutbox WHERE status=? LIMIT 1", (LEASED,)).first():
                return None
            row = conn.exec_driver_sql("SELECT event_id,category,subject,created_at,attempts,destination "
                "FROM notificationoutbox WHERE status=? AND next_attempt_at<=? ORDER BY next_attempt_at,event_id LIMIT 1",
                (PENDING, now)).first()
            if row is None:
                return None
            identifier, category, subject, created, attempts, destination = row
            token = secrets.token_hex(16)
            conn.exec_driver_sql("UPDATE notificationoutbox SET status=?,attempts=attempts+1,lease_token=?,lease_until=?,"
                "next_attempt_at=? WHERE event_id=?", (LEASED, token, now + LEASE_SECONDS,
                now + retry_delay(settings.notification_policy, attempts + 1), identifier))
            # Linearization point: a config change after this commit sees an already
            # started attempt. We cannot retract a provider request already in flight.
            s.commit()
            return Attempt(identifier, token, destination, category, subject, created, attempts + 1, notify.url(cfg))


@dataclass(frozen=True)
class Outcome:
    accepted: bool = False
    retryable: bool = False
    code: str = "delivery_error"
    retry_at: float | None = None


def retry_after(value: str | None, now: float) -> float | None:
    if not value or len(value) > 128:
        return None
    try:
        if value.strip().isdigit():
            result = now + int(value.strip())
        else:
            dt = parsedate_to_datetime(value)
            if dt.tzinfo is None:
                return None
            result = dt.timestamp()
        return max(now, result) if math.isfinite(result) else None
    except (ValueError, TypeError, OverflowError):
        return None


async def deliver(attempt: Attempt) -> Outcome:
    if attempt.category not in EVENTS:
        return Outcome(code="invalid_category")
    title, explanation, priority, tag = EVENTS[attempt.category]
    try:
        stamp = datetime.fromtimestamp(attempt.created_at, UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        return Outcome(code="invalid_event_time")
    message = f"{stamp}\n{attempt.subject}\n{explanation}"
    token = notify._private_http.set(True)
    try:
        # Total deadline as well as phase timeouts; no response body is read or logged.
        async with asyncio.timeout(HTTP_TIMEOUT_S):
            async with httpx.AsyncClient(timeout=HTTP_TIMEOUT_S, follow_redirects=False) as client:
                async with client.stream("POST", attempt.target, content=message.encode(), headers={
                    "Title": title, "Priority": priority, "Tags": tag, "User-Agent": identity.HTTP_USER_AGENT,
                    "X-EAM-Event-ID": attempt.event_id,
                }) as response:
                    code = response.status_code
                    return Outcome(200 <= code < 300, code in (408, 429) or 500 <= code < 600,
                                   f"http_{code}", retry_after(response.headers.get("Retry-After"), time.time()))
    except (httpx.UnsupportedProtocol, httpx.LocalProtocolError, httpx.InvalidURL):
        return Outcome(code="request_error")
    except (httpx.TransportError, TimeoutError) as error:
        cause = error
        for _ in range(16):
            if isinstance(cause, ssl.SSLCertVerificationError):
                return Outcome(code="tls_verification_failed")
            cause = cause.__cause__ or cause.__context__
            if cause is None:
                break
        return Outcome(retryable=True, code="transport_error")
    except httpx.HTTPError:
        return Outcome(code="request_error")
    finally:
        notify._private_http.reset(token)


def finish(engine, settings, attempt: Attempt, outcome: Outcome, *, now=None):
    allowed = {"delivery_error", "invalid_category", "invalid_event_time", "request_error",
               "transport_error", "tls_verification_failed"}
    code = outcome.code
    if code not in allowed and not (len(code) == 8 and code.startswith("http_")
                                    and code[5:].isdigit() and 100 <= int(code[5:]) <= 599):
        code = "delivery_error"
    with session_scope(engine) as s:
        conn = _reserve(s, settings)
        row = conn.exec_driver_sql("SELECT expires_at,max_attempts FROM notificationoutbox "
                                  "WHERE event_id=? AND status=? AND lease_token=?",
                                  (attempt.event_id, LEASED, attempt.token)).first()
        if row is None:
            return False  # stale completion cannot overwrite a newer lease/terminal result
        expires_at, max_attempts = row
        where, params = "event_id=? AND lease_token=?", (attempt.event_id, attempt.token)
        policy = settings.notification_policy
        with notification_config_lock(settings.data_dir):
            now = time.time() if now is None else now
            # Success is provider acceptance, not human acknowledgement. A response to
            # an already-started request can arrive after disablement/rotation/expiry.
            if outcome.accepted:
                _terminal(conn, where, params, DELIVERED, now, policy)
                return True
            try:
                cfg = notify.read_config(settings)
                changed = bool(cfg["channel"]) and notify.destination(cfg) != attempt.destination
            except notify.NotifyConfigError:
                changed = False  # fail closed at the next claim; never invent a destination
            if changed:
                state = CANCELLED
            elif expires_at <= now:
                state = EXPIRED
            elif not outcome.retryable or attempt.attempt >= max_attempts:
                state = FAILED
            else:
                due = now + retry_delay(policy, attempt.attempt)
                if outcome.retry_at is not None and math.isfinite(outcome.retry_at):
                    due = max(due, outcome.retry_at)
                # Keep the provider's requested time, even beyond expiry. The expiry
                # sweep then stops the task rather than retrying earlier than requested.
                conn.exec_driver_sql("UPDATE notificationoutbox SET status=?,next_attempt_at=?,lease_token=NULL,"
                    "lease_until=NULL,last_error=? WHERE " + where, (PENDING, due, code, *params))
                return True
            _terminal(conn, where, params, state, now, policy, code)
            return True


async def run(engine, settings):
    """Single serial worker. Shutdown waits for its current attempt; no orphan threads."""
    async def step():
        attempt = await asyncio.to_thread(claim, engine, settings)
        if attempt is None:
            return False
        outcome = await deliver(attempt)
        await asyncio.to_thread(finish, engine, settings, attempt, outcome)
        return True

    while True:
        task = asyncio.create_task(step())
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # Shield the whole claim/send/finalize unit, not just the HTTP request.
            # Never leave a claim thread running after application shutdown returns.
            try:
                await task
            except Exception:
                log.warning("notification worker stopped with an unfinished lease")
            raise
        except Exception:
            log.warning("notification worker degraded; retrying locally (details omitted)")
            await asyncio.sleep(ERROR_WAIT_SECONDS)
        else:
            # Bound loop rate even when the provider immediately rejects everything.
            await asyncio.sleep(POLL_SECONDS)


def inspect_status(settings) -> dict:
    """Local aggregate diagnostics, no config initialisation, bootstrap or network."""
    from contextlib import closing
    from . import db, schema
    from .maintenance import runtime_use
    from .migrate import existing_keys
    keys = existing_keys(settings)
    try:
        with runtime_use(settings.data_dir), closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
            conn.execute("BEGIN")
            schema.require_current(conn)
            result = summary(conn)
            try:
                cfg = notify.read_config(settings)
                result.update(configuration_valid=True, enabled=bool(cfg["enabled"] and cfg["channel"]))
            except notify.NotifyConfigError:
                result.update(configuration_valid=False, enabled=False)
            return result
    except schema.SchemaError:
        raise
    except Exception:
        raise schema.SchemaError("notification state could not be inspected") from None


def summary(conn) -> dict:
    counts = dict.fromkeys(STATUSES, 0)
    unknown = 0
    for status, count in conn.execute("SELECT status,count(*) FROM notificationoutbox GROUP BY status"):
        if status in counts:
            counts[status] = count
        else:
            unknown += count
    row = conn.execute("SELECT overflow_count,last_overflow_at FROM notificationstate WHERE id=?", (STATE_ID,)).fetchone()
    return {"counts": counts, "unknown_status_count": unknown,
            "overflow_count": row[0] if row else 0, "last_overflow_at": row[1] if row else None}
