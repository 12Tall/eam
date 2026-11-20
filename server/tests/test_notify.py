"""Alert notifications: unique channel id, real POST round-trip, disabled = silent."""

import http.server
import threading
import time

from eam_server import notify


class Capture(http.server.BaseHTTPRequestHandler):
    posts: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Capture.posts.append((self.path, dict(self.headers), body))
        self.send_response(200)
        self.send_header("Content-Length", "0")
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


def test_send_only_when_enabled(env):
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
        path, headers, body = _wait_posts(1)[-1]
        assert headers.get("Title") == "Lost device online" and b"PC-LOST" in body and headers.get("Priority") == "urgent"

        Capture.posts.clear()
        notify.save(settings, {**notify.load(settings), "enabled": False})
        notify.send("x", "y")
        time.sleep(0.3)
        assert not Capture.posts
    finally:
        srv.shutdown()
        notify.configure(None)
