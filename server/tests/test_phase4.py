"""Phase 4: uninstall codes, tamper alerts, silent devices."""

import json
import re
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from eam_server import services as svc
from eam_server.models import AuditLog, Device, utcnow
from eam_server.web import create_app

from .test_phase3 import active_device, send
from .test_web import csrf_of, login

IDENTITY_VECTORS = json.loads((Path(__file__).resolve().parents[2] / "testdata/vectors/identity_vectors.json").read_text())


def test_uninstall_hash_matches_go():
    vector = IDENTITY_VECTORS["uninstall"]
    assert svc.uninstall_hash(vector["device_id"], vector["code"]) == vector["hash"]


def test_uninstall_code_delivered_as_hash_and_revealed_with_audit(env, admin):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    code = svc.uninstall_code(keys.kek, agent.dev)
    assert re.fullmatch(r"[A-Z2-7]{4}(-[A-Z2-7]{4}){3}", code)
    with Session(engine) as s:
        out = svc._welcome(s, s.get(Device, agent.dev), keys)
    pol = next(o.body for o in out if o.kind == "policy")
    assert pol["uninstall_hash"] == svc.uninstall_hash(agent.dev, code) and code not in str(pol)
    c = TestClient(create_app(settings, keys, engine))
    login(c, "admin", "correct horse battery")
    r = c.post(f"/devices/{agent.dev}/uninstall-code", headers={"X-CSRF-Token": csrf_of(c)})
    assert code in r.text
    with Session(engine) as s:
        assert s.exec(select(AuditLog).where(AuditLog.action == "device.uninstall_code")).first()


def test_tamper_alerts_and_silent_devices(env, admin):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    send(keys, engine, agent, "event", {"level": "warn", "code": "tamper.restarted", "message": "guard restarted it"})
    send(keys, engine, agent, "event", {"level": "info", "code": "agent.updated", "message": "fine"})
    with Session(engine) as s:
        assert svc.tamper_alerts(s) == {agent.dev: 1}
        assert s.exec(select(AuditLog).where(AuditLog.action == "device.tamper")).first()
        dev = s.get(Device, agent.dev)
        dev.last_seen = utcnow() - timedelta(days=9)
        s.add(dev)
        s.commit()
    c = TestClient(create_app(settings, keys, engine))
    login(c, "admin", "correct horse battery")
    page = c.get("/devices").text
    assert "1 tamper alert" in page and ">silent<" in page
    assert agent.dev in c.get("/devices?status=silent").text and agent.dev in c.get("/devices?status=alerts").text
    assert "⚠ agent.tamper.restarted" in c.get(f"/devices/{agent.dev}?tab=events").text


def test_server_key_rotation(env):
    from eam_server import protocol as p
    from eam_server.config import load_keys, rotate_keys
    from eam_server.models import DeviceEvent
    settings, keys, engine = env
    agent = active_device(keys, engine)  # enrolled under generation 0
    old_pub = keys.identity.pub
    gen = rotate_keys(settings, keys)
    assert gen == 1 and keys.gen == 1 and load_keys(settings).gen == 1 and set(load_keys(settings).identities) == {0, 1}

    # the device still talks generation 0: accepted, and told the new keys
    out = send(keys, engine, agent, "hello", {"agent_version": "x", "capabilities": {}})
    rot = [o.body for o in out if o.kind == "server.rotate"]
    assert rot and rot[0]["gen"] == 1 and rot[0]["sign_pub"] == keys.sign_pub_b64

    # the agent switches: new box key -> new link key -> new tags (the MQTT worker refreshes its tag index per message)
    with Session(engine) as s:
        agent.tags.refresh(s)
    agent.server = keys.identity.pub
    agent.link = p.link_key(agent.id, agent.server.box_pub)
    send(keys, engine, agent, "heartbeat", {"console_user": "after rotation"})
    with Session(engine) as s:
        dev = s.get(Device, agent.dev)
        assert dev.server_gen == 1 and dev.console_user == "after rotation"
        assert s.exec(select(DeviceEvent).where(DeviceEvent.kind == "server_keys.switched")).first()
        assert not [o for o in svc._welcome(s, dev, keys) if o.kind == "server.rotate"]

    # going back to the old generation is refused
    agent.server, agent.link = old_pub, p.link_key(agent.id, old_pub.box_pub)
    send(keys, engine, agent, "heartbeat", {"console_user": "old key again"})
    with Session(engine) as s:
        assert s.get(Device, agent.dev).console_user == "after rotation"


def test_private_broker_hooks(env, admin, monkeypatch):
    from eam_server import protocol as p
    from eam_server.config import Settings
    settings, keys, engine = env
    monkeypatch.setenv("EAM_BROKER_HOOK_SECRET", "hook-secret")
    monkeypatch.setenv("EAM_BROKER_USERNAME", "eam-server")
    monkeypatch.setenv("EAM_BROKER_PASSWORD", "srv-pw")
    settings = Settings()
    agent = active_device(keys, engine)
    app = create_app(settings, keys, engine)
    c = TestClient(app)
    H = {"x-eam-broker-secret": "hook-secret"}
    tag = agent.tag
    pw = p.mqtt_password(agent.link, tag)
    assert pw == p.mqtt_password(p.link_key(keys.identity, agent.id.pub.box_pub), tag)  # both sides derive it
    auth = lambda u, pw_, cid: c.post("/mqtt/auth", headers=H, json={"username": u, "password": pw_, "clientid": cid}).json()  # noqa: E731
    acl = lambda u, t, a: c.post("/mqtt/acl", headers=H, json={"username": u, "topic": t, "action": a}).json()["result"]  # noqa: E731
    assert c.post("/mqtt/auth", json={"username": "eam-server", "password": "srv-pw"}).status_code == 404  # secret required
    assert auth("eam-server", "srv-pw", "eam-srv") == {"result": "allow", "is_superuser": True}
    assert auth("eam-server", "nope", "eam-srv")["result"] == "deny"
    assert auth(tag, pw, "eam-" + tag) == {"result": "allow", "is_superuser": False}
    assert auth(tag, "wrong", "eam-" + tag)["result"] == "deny"
    assert auth(tag, pw, "other-client")["result"] == "deny"
    stranger = "a" * 24
    assert auth(stranger, "", "eam-" + stranger)["result"] == "allow"  # enrolling device
    pre = f"eam/{keys.tenant}"
    assert acl(tag, f"{pre}/t/{tag}/down", "subscribe") == "allow"
    assert acl(tag, f"{pre}/t/{tag}/up", "publish") == "allow"
    assert acl(tag, f"{pre}/t/{tag}/down", "publish") == "deny"
    neighbour = p.tag(agent.link, p.epoch() + 1)
    assert acl(tag, f"{pre}/t/{neighbour}/down", "subscribe") == "allow"  # same device, next epoch
    assert acl(stranger, f"{pre}/t/{tag}/down", "subscribe") == "deny"
    assert acl(stranger, f"{pre}/t/{tag}/up", "publish") == "deny"
    assert acl(stranger, f"{pre}/enroll", "publish") == "allow"
    assert acl(stranger, "#", "subscribe") == "deny"
    assert acl(stranger, f"eam/{'0' * 32}/enroll", "publish") == "deny"  # other tenant


def test_mqtt_password_matches_go():
    from eam_server import protocol as p
    # agent/internal/protocol/envelope_test.go: TestMQTTPasswordVector
    vector = IDENTITY_VECTORS["mqtt"]
    assert p.mqtt_password(bytes.fromhex(vector["link_hex"]), vector["tag"]) == vector["password"]
