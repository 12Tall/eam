"""Alert notifications: unique channel id, real POST round-trip, disabled = silent."""

import asyncio
import http.server
import logging
import threading
import time

from eam_server import notify, outbox


class Capture(http.server.BaseHTTPRequestHandler):
    posts: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Capture.posts.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.send_header("X-Synthetic-Echo", self.path)
        self.end_headers()


def _wait_posts(n=1, t=3.0):
    end = time.time() + t
    while len(Capture.posts) < n and time.time() < end:
        time.sleep(0.02)
    return Capture.posts


def test_channel_is_unique_and_persistent(env):
    settings, _, _ = env
    cfg = notify.load(settings)
    assert cfg["channel"].startswith("eam-") and len(cfg["channel"]) > 12 and not cfg["enabled"]
    assert notify.load(settings)["channel"] == cfg["channel"]           # persisted
    new = notify.regenerate(settings)["channel"]
    assert new != cfg["channel"] and notify.load(settings)["channel"] == new   # unique + changed


def test_send_only_when_enabled(env, caplog):
    caplog.set_level(logging.DEBUG)
    settings, keys, engine = env
    Capture.posts.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Capture)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        notify.save(settings, {**notify.load(settings), "enabled": True, "server": base})
        notify.configure(settings)
        ok, _ = notify.test(settings)
        assert ok and _wait_posts(1)[-1][0].endswith(notify.load(settings)["channel"])

        Capture.posts.clear()
        # a lost device coming online raises an urgent alert via services.handle_inbound
        from .test_phase3 import active_device, send
        from sqlmodel import Session
        from eam_server.models import Device
        agent = active_device(keys, engine)
        with Session(engine) as s:
            d = s.get(Device, agent.dev)
            d.status, d.online, d.hostname = "lost", False, "PC-LOST"
            s.add(d)
            s.commit()
        send(keys, engine, agent, "heartbeat", {"console_user": "u"})
        assert not Capture.posts  # admission alone never makes a network request
        attempt = outbox.claim(engine, settings)
        assert attempt is not None
        outbox.finish(engine, settings, attempt, asyncio.run(outbox.deliver(attempt)))
        path, headers, body = _wait_posts(1)[-1]
        assert headers.get("Title") == "Lost device online" and b"PC-LOST" in body and headers.get("Priority") == "urgent"
        assert notify.load(settings)["channel"] not in caplog.text
        assert "PC-LOST" not in caplog.text

        Capture.posts.clear()
        notify.save(settings, {**notify.load(settings), "enabled": False})
        notify.send("x", "y")
        time.sleep(0.3)
        assert not Capture.posts
    finally:
        srv.shutdown()
        notify.configure(None)


def test_wipe_otp_required_flow(env, admin):
    """A real wipe needs a one-time code delivered to the alert channel (opt-in policy)."""
    import re
    from fastapi.testclient import TestClient
    from sqlmodel import Session
    from eam_server import services as svc
    from eam_server.web import create_app
    from .test_phase3 import active_device
    from .test_web import csrf_of, login

    settings, keys, engine = env
    agent = active_device(keys, engine)
    host = "PC-01"  # FakeAgent enrolls with hostname PC-01

    Capture.posts.clear()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Capture)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        notify.save(settings, {**notify.load(settings), "enabled": True, "server": f"http://127.0.0.1:{srv.server_port}"})
        with Session(engine) as s:
            svc.set_policy(s, {"wipe_require_otp": True})
            s.commit()
        c = TestClient(create_app(settings, keys, engine))  # configures notify
        login(c, "admin", "correct horse battery")
        csrf = csrf_of(c)
        base = {"action": "wipe.selective", "paths": "C:\\Users\\*\\Documents", "confirm": host, "csrf": csrf}

        # dry-run does not need a code
        assert c.post(f"/devices/{agent.dev}/command", data={**base, "dry_run": "true"}).status_code == 200
        # a real wipe without a code is refused
        assert c.post(f"/devices/{agent.dev}/command", data=base).status_code == 400
        # request a code; it is pushed to the channel, never returned in the HTTP response
        r = c.post(f"/devices/{agent.dev}/wipe-otp", headers={"X-CSRF-Token": csrf})
        assert r.status_code == 200 and not re.search(r"\d{6}", r.text)
        code = re.search(rb"code (\d{6})", _wait_posts(1)[-1][2]).group(1).decode()
        # wrong code refused, right code accepted (and single-use)
        assert c.post(f"/devices/{agent.dev}/command", data={**base, "otp": "000000"}).status_code == 400
        assert c.post(f"/devices/{agent.dev}/command", data={**base, "otp": code}).status_code == 200
        assert c.post(f"/devices/{agent.dev}/command", data={**base, "otp": code}).status_code == 400  # reused
    finally:
        srv.shutdown()
        notify.configure(None)
