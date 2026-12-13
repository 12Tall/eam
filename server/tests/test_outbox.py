"""Synthetic temporary stores and mocked HTTP only; no external notification service."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime
from email.utils import format_datetime
import json
import logging
import os
import ssl
import subprocess
import sys
import time

import httpx
import pytest
from sqlmodel import Session

from eam_server import __main__ as cli
from eam_server import backup, db, maintenance, migrate, notify, outbox, schema, services
from eam_server.config import Settings, init_keys, load_keys
from eam_server.models import Device, Setting
from eam_server.notification_policy import (
    ACTIVE, CANCELLED, DELIVERED, EXPIRED, FAILED, LEASED, LEASE_SECONDS,
    NotificationPolicy, PENDING, TERMINAL,
)

NOW = 1_800_000_000.0
SECRET_CHANNEL = "synthetic-private-channel"
PASSPHRASE = "synthetic notification recovery passphrase"


@pytest.fixture
def box(env):
    settings, keys, engine = env
    settings.notification_policy = NotificationPolicy(ttl_seconds=40, max_attempts=2,
        retry_initial_seconds=2, retry_max_seconds=8, retention_seconds=10, max_records=3)
    notify.save(settings, {"enabled": True, "server": "https://notify.example.invalid", "channel": SECRET_CHANNEL})
    return settings, keys, engine


def add(box, identifier="synthetic-event", *, category="tamper", subject="SYNTHETIC-PC", now=NOW):
    settings, _, engine = box
    with db.session_scope(engine) as s:
        return outbox.enqueue(s, settings, identifier, category, subject, occurred_at=now)


def rows(box):
    settings, keys, _ = box
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        names = [r[1] for r in conn.execute("PRAGMA table_info(notificationoutbox)")]
        return [dict(zip(names, r)) for r in conn.execute("SELECT * FROM notificationoutbox ORDER BY event_id")]


def sweep(box, now):
    settings, _, engine = box
    with db.session_scope(engine) as s:
        outbox.reconcile(s, settings, now=now)


def test_enqueue_commits_and_rolls_back_with_business_event(box):
    settings, _, engine = box
    with Session(engine) as s:
        s.add(Setting(key="synthetic-business", value="committed"))
        assert outbox.enqueue(s, settings, "one", "tamper", "SYNTHETIC-PC", occurred_at=NOW) == "queued"
        assert not rows(box)  # another connection sees neither the uncommitted row nor a send
        s.rollback()
    assert rows(box) == []
    with db.session_scope(engine) as s:
        assert s.get(Setting, "synthetic-business") is None
        s.add(Setting(key="synthetic-business", value="committed"))
        outbox.enqueue(s, settings, "one", "tamper", occurred_at=NOW)
    assert rows(box)[0]["status"] == PENDING


def test_duplicate_capacity_overflow_and_rollback(box):
    settings, keys, engine = box
    settings.notification_policy = replace(settings.notification_policy, max_records=1)
    assert add(box) == "queued"
    assert add(box) == "duplicate"
    with Session(engine) as s:
        assert outbox.enqueue(s, settings, "rolled-back-drop", "tamper", occurred_at=NOW) == "overflow"
        s.rollback()
    assert outbox.inspect_status(settings)["overflow_count"] == 0
    with db.session_scope(engine) as s:
        s.add(Setting(key="business-despite-overflow", value="yes"))
        assert outbox.enqueue(s, settings, "dropped", "tamper", occurred_at=NOW) == "overflow"
    assert outbox.inspect_status(settings)["overflow_count"] == 1
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT value FROM setting WHERE key='business-despite-overflow'").fetchone() == ("yes",)
    assert len(rows(box)) == 1


def test_independent_connections_serialize_capacity_and_claim(box):
    settings, _, engine = box
    settings.notification_policy = replace(settings.notification_policy, max_records=1)
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = list(pool.map(lambda n: add(box, f"event-{n}"), range(4)))
    assert result.count("queued") == 1 and result.count("overflow") == 3
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = list(pool.map(lambda _: outbox.claim(engine, settings, now=NOW), range(4)))
    assert sum(a is not None for a in attempts) == 1
    assert rows(box)[0]["attempts"] == 1


def test_disabled_does_not_collect_new_events_and_paused_expiry_does_not_extend(box):
    settings, _, engine = box
    add(box)
    cfg = notify.load(settings)
    notify.save(settings, {**cfg, "enabled": False})
    assert add(box, "disabled-event") == "disabled"
    assert outbox.claim(engine, settings, now=NOW + 1) is None
    assert rows(box)[0]["status"] == PENDING
    assert rows(box)[0]["expires_at"] == NOW + settings.notification_policy.ttl_seconds
    notify.save(settings, {**cfg, "enabled": True})
    assert outbox.claim(engine, settings, now=NOW + settings.notification_policy.ttl_seconds) is None
    assert rows(box)[0]["status"] == EXPIRED


@pytest.mark.parametrize("change", ["server", "channel", "away-and-back"])
def test_destination_rotation_cancels_old_queue_not_redirects(box, change):
    settings, _, engine = box
    add(box)
    original = notify.load(settings)
    if change == "server":
        notify.save(settings, {**original, "server": "https://other.example.invalid"})
    else:
        notify.regenerate(settings)
        if change == "away-and-back":
            notify.save(settings, original)
    assert outbox.claim(engine, settings, now=NOW) is None
    assert rows(box)[0]["status"] == CANCELLED
    assert add(box, "new-destination") == "queued"
    attempt = outbox.claim(engine, settings, now=NOW)
    assert attempt.event_id == "new-destination"


@pytest.mark.parametrize("accepted,expected", [(True, DELIVERED), (False, CANCELLED)])
def test_rotation_does_not_retract_inflight_and_failure_is_not_retried(box, accepted, expected):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    notify.regenerate(settings)
    sweep(box, NOW + 1)
    assert rows(box)[0]["status"] == LEASED
    outbox.finish(engine, settings, attempt, outbox.Outcome(accepted=accepted, retryable=True, code="http_503"), now=NOW + 2)
    assert rows(box)[0]["status"] == expected
    assert outbox.claim(engine, settings, now=NOW + 3) is None


def test_stale_lease_recovery_after_reopen_and_attempt_limit(box):
    settings, keys, engine = box
    settings.notification_policy = replace(settings.notification_policy, ttl_seconds=LEASE_SECONDS * 4)
    add(box)
    first = outbox.claim(engine, settings, now=NOW)
    engine.dispose()
    engine = db.make_engine(settings.db_path, keys.db_key)
    try:
        assert outbox.claim(engine, settings, now=NOW + LEASE_SECONDS - 1) is None
        second = outbox.claim(engine, settings, now=NOW + LEASE_SECONDS)
        assert second.attempt == 2 and first.token != second.token
        assert not outbox.finish(engine, settings, first, outbox.Outcome(accepted=True), now=NOW + LEASE_SECONDS + 1)
        assert outbox.claim(engine, settings, now=NOW + LEASE_SECONDS * 2) is None
        assert rows(box)[0]["status"] == FAILED
    finally:
        engine.dispose()


def test_retry_after_beyond_expiry_never_sends_early(box):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    later = NOW + settings.notification_policy.ttl_seconds + 100
    outbox.finish(engine, settings, attempt, outbox.Outcome(retryable=True, code="http_429", retry_at=later), now=NOW + 1)
    assert rows(box)[0]["next_attempt_at"] == later
    assert outbox.claim(engine, settings, now=NOW + 20) is None
    assert outbox.claim(engine, settings, now=NOW + settings.notification_policy.ttl_seconds) is None
    assert rows(box)[0]["status"] == EXPIRED


def test_retry_limits_and_permanent_failure(box):
    settings, _, engine = box
    add(box)
    first = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, first, outbox.Outcome(retryable=True, code="http_503"), now=NOW)
    due = rows(box)[0]["next_attempt_at"]
    assert NOW < due <= NOW + settings.notification_policy.retry_initial_seconds
    assert outbox.claim(engine, settings, now=due - .01) is None
    second = outbox.claim(engine, settings, now=due)
    outbox.finish(engine, settings, second, outbox.Outcome(retryable=True, code="http_503"), now=due)
    assert rows(box)[0]["status"] == FAILED
    add(box, "permanent")
    attempt = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, attempt, outbox.Outcome(code="http_403"), now=NOW)
    assert all(r["status"] == FAILED for r in rows(box))


def test_cleanup_requires_terminal_retention_and_expiry_and_retains_business(box):
    settings, _, engine = box
    settings.notification_policy = replace(settings.notification_policy, max_records=1)
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, attempt, outbox.Outcome(accepted=True), now=NOW)
    with db.session_scope(engine) as s:
        s.add(Setting(key="preserved-business", value="yes"))
    sweep(box, NOW + settings.notification_policy.retention_seconds)
    assert rows(box)  # expiry is later than retention
    assert add(box, "must-drop") == "overflow"
    sweep(box, NOW + settings.notification_policy.ttl_seconds)
    assert not rows(box)
    assert add(box, "after-cleanup", now=NOW + 50) == "queued"
    with Session(engine) as s:
        assert s.get(Setting, "preserved-business").value == "yes"
    assert outbox.inspect_status(settings)["overflow_count"] == 1


def test_failed_cleanup_waits_full_retention_after_late_failure(box):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, attempt, outbox.Outcome(code="http_403"), now=NOW + 39)
    sweep(box, NOW + settings.notification_policy.ttl_seconds)
    assert rows(box)
    sweep(box, NOW + 39 + settings.notification_policy.retention_seconds)
    assert not rows(box)


def test_configuration_invalid_is_not_repaired_or_used(box):
    settings, _, engine = box
    add(box)
    settings.notify_path.write_text("{synthetic malformed configuration")
    before = settings.notify_path.read_bytes()
    with pytest.raises(notify.NotifyConfigError):
        outbox.claim(engine, settings, now=NOW)
    assert settings.notify_path.read_bytes() == before
    assert rows(box)[0]["attempts"] == 0
    assert outbox.inspect_status(settings)["configuration_valid"] is False


def test_no_config_or_network_bootstrap_for_readonly_diagnostics(env, monkeypatch, capsys):
    settings, _, _ = env
    monkeypatch.setattr(cli, "_bootstrap", lambda *_: pytest.fail("status attempted bootstrap"))
    monkeypatch.setattr(notify, "load", lambda *_: pytest.fail("status initialised config"))
    monkeypatch.setattr(notify, "_post", lambda *_: pytest.fail("status contacted provider"))
    assert cli.main(["alerts-status"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["overflow_count"] == 0 and not report["enabled"]
    assert not settings.notify_path.exists()


def test_business_alert_payload_is_minimal_and_transactional(box):
    settings, _, engine = box
    notify.configure(settings)
    device = Device(id="synthetic-device", sign_pub="synthetic", box_pub="synthetic", hostname="SYNTHETIC-PC",
                    public_ip="192.0.2.10", console_user="synthetic-secret-user", last_seq_in=17)
    try:
        with db.session_scope(engine) as s:
            services.alert(s, device, "lost_online")
            services.alert(s, device, "lost_online")
        data = json.dumps(rows(box))
        assert len(rows(box)) == 1 and "SYNTHETIC-PC" in data
        for private in (device.public_ip, device.console_user, SECRET_CHANNEL, "notify.example.invalid"):
            assert private not in data
        with Session(engine) as s:
            services.alert(s, device, "tamper")
            s.rollback()
        assert len(rows(box)) == 1
    finally:
        notify.configure(None)


@pytest.mark.parametrize("code,retryable", [(200, False), (204, False), (400, False), (401, False),
    (403, False), (404, False), (302, False), (408, True), (429, True), (500, True), (503, True)])
def test_mock_transport_classification_no_redirects_or_secret_logging(box, monkeypatch, caplog, code, retryable):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    captured = []
    client = httpx.AsyncClient

    def handler(request):
        captured.append(request)
        return httpx.Response(code, headers={"Retry-After": "120", "Location": "https://redirect.example.invalid"},
                              content=b"synthetic sensitive provider body must not be retained")

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    caplog.set_level(logging.DEBUG)
    result = asyncio.run(outbox.deliver(attempt))
    assert result.accepted == (200 <= code < 300) and result.retryable == retryable
    assert len(captured) == 1 and captured[0].headers["X-EAM-Event-ID"] == attempt.event_id
    assert b"SYNTHETIC-PC" in captured[0].content and b"Device integrity alert" in captured[0].content
    assert SECRET_CHANNEL not in caplog.text and "SYNTHETIC-PC" not in caplog.text
    assert SECRET_CHANNEL not in repr(attempt) and "sensitive provider body" not in repr(result)


def test_transport_failure_redacts_exception_and_total_timeout(box, monkeypatch, caplog):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    client = httpx.AsyncClient

    def handler(request):
        raise httpx.ConnectError("synthetic failure with " + SECRET_CHANNEL, request=request)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    result = asyncio.run(outbox.deliver(attempt))
    assert result.retryable and result.code == "transport_error"
    assert SECRET_CHANNEL not in repr(result) + caplog.text

    async def slow(request):
        await asyncio.sleep(1)
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(slow), **kw))
    monkeypatch.setattr(outbox, "HTTP_TIMEOUT_S", .01)
    assert asyncio.run(outbox.deliver(attempt)).retryable


def test_retry_after_numeric_date_and_invalid_values():
    assert outbox.retry_after("120", NOW) == NOW + 120
    stamp = format_datetime(datetime.fromtimestamp(NOW + 300, UTC), usegmt=True)
    assert outbox.retry_after(stamp, NOW) == NOW + 300
    for value in (None, "", "-1", "NaN", "secret-invalid", "9" * 129):
        assert outbox.retry_after(value, NOW) is None
    policy = NotificationPolicy()
    for attempt in (1, 12, 1_000_000):
        assert 0 < outbox.retry_delay(policy, attempt, jitter=0) <= policy.retry_max_seconds


def test_worker_shutdown_drains_active_attempt_without_orphan_sender(box, monkeypatch):
    settings, _, engine = box
    add(box, now=time.time())

    async def scenario():
        started, finish = asyncio.Event(), asyncio.Event()

        async def provider(attempt):
            started.set()
            await finish.wait()
            return outbox.Outcome(accepted=True)

        monkeypatch.setattr(outbox, "deliver", provider)
        worker = asyncio.create_task(outbox.run(engine, settings))
        await asyncio.wait_for(started.wait(), 2)
        worker.cancel()
        await asyncio.sleep(.02)
        assert not worker.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(worker, 2)
    asyncio.run(scenario())
    assert rows(box)[0]["status"] == DELIVERED


def test_backup_and_offline_recovery_preserve_queue_without_sending(box, tmp_path, monkeypatch):
    settings, keys, engine = box
    add(box)
    monkeypatch.setattr(notify, "_post", lambda *_: pytest.fail("backup sent notification"))
    out = tmp_path / "queue.eamb"
    backup.create(settings, keys.db_key, out, PASSPHRASE)
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]
    restored = Settings(data_dir=tmp_path / "restored")
    backup.restore(restored, out, PASSPHRASE)
    assert outbox.inspect_status(restored)["counts"][PENDING] == 1


def test_v1_requires_explicit_migration_and_preserves_verified_old_bundle(tmp_path, monkeypatch):
    settings = Settings(data_dir=tmp_path / "v1")
    init_keys(settings)
    keys = load_keys(settings)
    with monkeypatch.context() as patch:
        patch.setattr(schema, "MIGRATIONS", schema.MIGRATIONS[:1])
        engine = db.make_engine(settings.db_path, keys.db_key)
        with db.session_scope(engine) as s:
            s.add(Setting(key="preserved", value="synthetic-v1"))
        engine.dispose()
    assert migrate.status(settings)["state"] == "upgrade-required"
    with pytest.raises(schema.SchemaError, match="offline migration"):
        db.make_engine(settings.db_path, keys.db_key)
    out = tmp_path / "v1-before.eamb"
    assert migrate.upgrade(settings, out, PASSPHRASE)["version"] == schema.current_version()
    with closing(db._connect(settings.db_path, keys.db_key, readonly=True)) as conn:
        assert conn.execute("SELECT value FROM setting WHERE key='preserved'").fetchone() == ("synthetic-v1",)
        assert conn.execute("SELECT count(*) FROM notificationoutbox").fetchone() == (0,)
    assert backup.check_recovery(out, PASSPHRASE)["database_verified"]
    restored = Settings(data_dir=tmp_path / "restored-v1")
    backup.restore(restored, out, PASSPHRASE)
    assert migrate.status(restored)["version"] == schema.BASELINE_VERSION


@pytest.mark.parametrize("name,value", [("ttl_seconds", 0), ("ttl_seconds", float("nan")),
    ("retention_seconds", -1), ("max_attempts", 1.5), ("max_records", True), ("retry_max_seconds", float("inf"))])
def test_policy_rejects_invalid_values(name, value):
    with pytest.raises(ValueError):
        replace(NotificationPolicy(), **{name: value})


def test_environment_configuration_uses_one_default_source(monkeypatch):
    for name in NotificationPolicy.__dataclass_fields__:
        monkeypatch.setenv("EAM_NOTIFY_" + name.upper(), "")
    assert Settings().notification_policy == NotificationPolicy()
    monkeypatch.setenv("EAM_NOTIFY_MAX_RECORDS", "5")
    assert Settings().notification_policy.max_records == 5
    monkeypatch.setenv("EAM_NOTIFY_MAX_ATTEMPTS", "not-an-integer")
    with pytest.raises(ValueError, match="EAM_NOTIFY_MAX_ATTEMPTS"):
        Settings()


def test_expiry_clock_is_sampled_after_writer_admission(box, monkeypatch):
    settings, _, engine = box
    add(box)
    clock = [NOW]
    original = outbox._reserve

    def waited(*args):
        conn = original(*args)
        clock[0] = NOW + settings.notification_policy.ttl_seconds
        return conn

    monkeypatch.setattr(outbox, "_reserve", waited)
    monkeypatch.setattr(outbox.time, "time", lambda: clock[0])
    assert outbox.claim(engine, settings) is None
    assert rows(box)[0]["status"] == EXPIRED


def test_missing_configuration_pauses_without_cancelling_or_repairing(box):
    settings, _, engine = box
    add(box)
    saved = settings.notify_path.read_bytes()
    settings.notify_path.unlink()
    assert outbox.claim(engine, settings, now=NOW) is None
    assert not settings.notify_path.exists() and rows(box)[0]["status"] == PENDING
    settings.notify_path.write_bytes(saved)
    assert outbox.claim(engine, settings, now=NOW) is not None


@pytest.mark.parametrize("change", [{"channel": ""}, {"server": None}, {"enabled": "false"}])
def test_incomplete_existing_configuration_is_not_silently_regenerated(box, change):
    settings, _, _ = box
    original = notify.load(settings)
    settings.notify_path.write_text(json.dumps({**original, **change}))
    before = settings.notify_path.read_bytes()
    with pytest.raises(notify.NotifyConfigError):
        notify.load(settings)
    assert settings.notify_path.read_bytes() == before


def test_provider_io_holds_no_snapshot_gate_config_lock_or_sql_writer(box, monkeypatch):
    settings, keys, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    client = httpx.AsyncClient

    def handler(request):
        with maintenance.capture(settings.data_dir, time.monotonic() + 1):
            lease = maintenance._Lease(settings.data_dir, exclusive=True, filename=maintenance.NOTIFY_LOCK_FILENAME)
            try:
                assert lease.attempt()
            finally:
                lease.close()
            with closing(db._connect(settings.db_path, keys.db_key)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.rollback()
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    assert asyncio.run(outbox.deliver(attempt)).accepted


def test_tls_verification_failure_is_permanent_and_redacted(box, monkeypatch):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    client = httpx.AsyncClient

    def handler(request):
        try:
            raise ssl.SSLCertVerificationError("synthetic " + SECRET_CHANNEL)
        except ssl.SSLCertVerificationError as cause:
            raise httpx.ConnectError("synthetic " + SECRET_CHANNEL, request=request) from cause

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    result = asyncio.run(outbox.deliver(attempt))
    assert not result.retryable and result.code == "tls_verification_failed"
    assert SECRET_CHANNEL not in repr(result)


def test_cross_process_claim_survives_exit_without_finalize(box):
    settings, _, engine = box
    settings.notification_policy = replace(settings.notification_policy, ttl_seconds=LEASE_SECONDS * 4)
    add(box)
    code = '''
import sys
from eam_server import db,outbox
from eam_server.config import Settings,load_keys
settings=Settings()
engine=db.make_engine(settings.db_path,load_keys(settings).db_key)
try:
    print('CLAIMED' if outbox.claim(engine,settings,now=float(sys.argv[1])) else 'NONE')
finally:
    engine.dispose()
'''
    env = {k:v for k,v in os.environ.items() if not k.startswith("EAM_")}
    env["EAM_DATA_DIR"] = str(settings.data_dir)
    result = subprocess.run([sys.executable, "-c", code, str(NOW)], env=env, capture_output=True,
                            text=True, check=True, timeout=10)
    assert result.stdout.strip() == "CLAIMED"
    assert outbox.claim(engine, settings, now=NOW + 1) is None
    again = outbox.claim(engine, settings, now=NOW + LEASE_SECONDS)
    assert again is not None and again.attempt == 2


def test_oversized_integer_policy_is_rejected_cleanly():
    with pytest.raises(ValueError):
        NotificationPolicy(max_records=10 ** 1000)


def test_notification_migration_is_immutable():
    step = next(s for s in schema.MIGRATIONS if s.identifier == "0002_notification_outbox")
    assert step.checksum == "f0d356bc2b3ecf9bbe92d16f185fcc110341df7c1442debd64b4e7192fb06397"


def test_failure_metadata_does_not_accept_free_form_error_text(box):
    settings, _, engine = box
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, attempt, outbox.Outcome(code=SECRET_CHANNEL), now=NOW)
    assert rows(box)[0]["last_error"] == "delivery_error"
    assert SECRET_CHANNEL not in json.dumps(rows(box))


def test_ambiguous_provider_acceptance_can_duplicate_with_same_event_id(box, monkeypatch):
    settings, _, engine = box
    add(box)
    seen = []
    client = httpx.AsyncClient

    def handler(request):
        seen.append(request.headers["X-EAM-Event-ID"])
        if len(seen) == 1:
            # Simulate acceptance followed by a lost response, without contacting any provider.
            raise httpx.ReadTimeout("synthetic response loss", request=request)
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    first = outbox.claim(engine, settings, now=NOW)
    outbox.finish(engine, settings, first, asyncio.run(outbox.deliver(first)), now=NOW)
    second = outbox.claim(engine, settings, now=rows(box)[0]["next_attempt_at"])
    outbox.finish(engine, settings, second, asyncio.run(outbox.deliver(second)), now=NOW + 3)
    assert seen == [first.event_id, first.event_id]
    assert rows(box)[0]["status"] == DELIVERED


def test_existing_private_config_url_credentials_never_enter_queue_or_logs(box, monkeypatch, caplog):
    settings, _, engine = box
    cfg = notify.load(settings)
    notify.save(settings, {**cfg, "server": "https://synthetic-user:synthetic-password@notify.example.invalid"})
    add(box)
    attempt = outbox.claim(engine, settings, now=NOW)
    client = httpx.AsyncClient

    def handler(request):
        assert request.headers.get("Authorization", "").startswith("Basic ")
        return httpx.Response(200)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw))
    caplog.set_level(logging.DEBUG)
    assert asyncio.run(outbox.deliver(attempt)).accepted
    for secret in ("synthetic-user", "synthetic-password", SECRET_CHANNEL):
        assert secret not in repr(attempt) + json.dumps(rows(box)) + caplog.text
