import json
import time

from sqlmodel import Session, select

from eam_server import protocol as p
from eam_server import services as svc
from eam_server.models import AuditLog, Command, Device, RecoveryKey

from .conftest import FakeAgent, make_token, seal_out


_TAGS: dict[str, svc.TagIndex] = {}


def tags_for(keys) -> svc.TagIndex:
    return _TAGS.setdefault(keys.tenant, svc.TagIndex(keys))


def handle(keys, engine, topic, payload):
    with Session(engine, expire_on_commit=False) as s:
        out = svc.handle_inbound(s, keys, p.Topics(keys.tenant), tags_for(keys), topic, payload)
        s.commit()
    return out


def enrolled_agent(keys, engine) -> FakeAgent:
    agent = FakeAgent(keys, make_token(engine))
    out = handle(keys, engine, *agent.enroll())
    assert [o.kind for o in out] == ["enroll.status"] and out[0].body["status"] == "pending"
    with Session(engine, expire_on_commit=False) as s:
        out = svc.approve_device(s, agent.dev, "admin", keys=keys)
        s.commit()
    assert [o.kind for o in out] == ["enroll.status", "policy", "server.heartbeat"]
    for o in out:
        seal_out(keys, engine, o, agent)
    return agent


def test_full_flow(env):
    _, keys, engine = env
    agent = enrolled_agent(keys, engine)

    # hello -> policy + heartbeat
    out = handle(keys, engine, *agent.envelope("hello", {"agent_version": "0.1.0", "capabilities": {"bitlocker": True}}))
    assert [o.kind for o in out] == ["policy", "server.heartbeat"]

    # inventory (big -> compressed)
    inv = {"hardware": {"serial": "SN123", "model": "Latitude"}, "os": {"hostname": "PC-01", "caption": "Windows 11 Pro"},
           "users": {"console_user": "PC-01\\alice"}, "network": {"public_ip": "203.0.113.5"},
           "location": {"city": "Shenzhen", "country": "CN", "lat": 22.5, "lon": 114.0},
           "bitlocker": [{"mount": "C:", "volume_status": "FullyEncrypted", "protection_status": "On"}],
           "software": [{"name": f"App {i}", "version": "1.0"} for i in range(300)]}
    topic, raw = agent.envelope("inventory", inv)
    assert len(raw) < 6000  # compressed inside the box
    handle(keys, engine, topic, raw)
    with Session(engine, expire_on_commit=False) as s:
        dev = s.get(Device, agent.dev)
        assert dev.console_user == "PC-01\\alice" and dev.geo == "Shenzhen, CN" and dev.online
        assert dev.bitlocker_summary == "C: FullyEncrypted/On"

    # escrow -> ack, stored encrypted
    pw = "111111-222222-333333-444444-555555-666666-777777-888888"
    out = handle(keys, engine, *agent.envelope("escrow", {"volumes": [{"mount": "C:", "protector_id": "{P1}", "recovery_password": pw}]}))
    assert out[0].kind == "escrow.ack" and out[0].body["protector_ids"] == ["{P1}"]
    with Session(engine, expire_on_commit=False) as s:
        rk = s.exec(select(RecoveryKey)).one()
        assert pw not in rk.ciphertext and svc.open_secret(keys.kek, rk) == pw

    # rotation: new protector -> old one superseded
    handle(keys, engine, *agent.envelope("escrow", {"volumes": [{"mount": "C:", "protector_id": "{P2}", "recovery_password": pw[::-1]}]}))
    with Session(engine, expire_on_commit=False) as s:
        rks = {r.protector_id: r for r in s.exec(select(RecoveryKey)).all()}
        assert rks["{P1}"].superseded_at is not None and rks["{P2}"].superseded_at is None

    # command lifecycle
    with Session(engine, expire_on_commit=False) as s:
        c = svc.create_command(s, agent.dev, "ping", {}, False, "admin")
        s.commit()
        due = svc.due_commands(s)
        assert [d.id for d in due] == [c.id]
        body = svc.cmd_body(due[0], keys.kek)
        svc.mark_sent(due[0])
        s.add(due[0])
        s.commit()
    assert body["action"] == "ping" and body["expires_at"] > 0
    handle(keys, engine, *agent.envelope("cmd.ack", {"command_id": c.id, "state": "received"}))
    handle(keys, engine, *agent.envelope("cmd.result", {"command_id": c.id, "ok": True, "output": "pong"}))
    with Session(engine, expire_on_commit=False) as s:
        c2 = s.get(Command, c.id)
        assert c2.status == "succeeded" and c2.result_obj()["output"] == "pong"


def test_replay_and_forgery_rejected(env):
    _, keys, engine = env
    agent = enrolled_agent(keys, engine)
    topic, raw = agent.envelope("heartbeat", {"console_user": "x"})
    handle(keys, engine, topic, raw)
    assert handle(keys, engine, topic, raw) == []  # replay
    with Session(engine, expire_on_commit=False) as s:
        assert s.get(Device, agent.dev).last_seq_in == agent.seq

    # attacker with own keys pretending to be the device
    evil = FakeAgent(keys, "x")
    evil.dev = agent.dev
    evil.seq = 1000
    topic, raw = evil.envelope("cmd.result", {"command_id": "x", "ok": True})
    assert handle(keys, engine, topic, raw) == []
    with Session(engine, expire_on_commit=False) as s:
        assert s.get(Device, agent.dev).last_seq_in == agent.seq

    # message on another device's topic
    other = enrolled_agent(keys, engine)
    _, raw = other.envelope("heartbeat", {})
    assert handle(keys, engine, p.Topics(keys.tenant).up(agent.tag), raw) == []

    # the device id never appears on the wire
    topic, raw = agent.envelope("heartbeat", {"console_user": "x"})
    assert agent.dev not in topic and agent.dev.encode() not in raw
    assert p.b64e(agent.id.pub.sign_pub).encode() not in agent.enroll()[1]


def test_invalid_token_creates_nothing(env):
    _, keys, engine = env
    agent = FakeAgent(keys, "not-a-token")
    assert handle(keys, engine, *agent.enroll()) == []
    with Session(engine, expire_on_commit=False) as s:
        assert s.exec(select(Device)).first() is None
        assert s.exec(select(AuditLog).where(AuditLog.action == "enroll.invalid_token")).first() is not None


def test_pending_device_cannot_send_messages(env):
    _, keys, engine = env
    agent = FakeAgent(keys, make_token(engine))
    handle(keys, engine, *agent.enroll())
    assert handle(keys, engine, *agent.envelope("inventory", {"os": {"hostname": "evil"}})) == []


def test_lwt_marks_offline_only_for_current_session(env):
    _, keys, engine = env
    agent = enrolled_agent(keys, engine)
    handle(keys, engine, *agent.envelope("hello", {}))
    old = p.seal(agent.id, agent.server, p.make_message("offline", {}), t=p.T_LWT, src=agent.tag, dst="server",
                 seq=0, now=1)  # will from an old session
    handle(keys, engine, p.Topics(keys.tenant).lwt(agent.tag), old.to_json())
    with Session(engine, expire_on_commit=False) as s:
        assert s.get(Device, agent.dev).online
    cur = p.seal(agent.id, agent.server, p.make_message("offline", {}), t=p.T_LWT, src=agent.tag, dst="server", seq=agent.seq)
    handle(keys, engine, p.Topics(keys.tenant).lwt(agent.tag), cur.to_json())
    with Session(engine, expire_on_commit=False) as s:
        assert not s.get(Device, agent.dev).online


def test_hello_resends_open_commands(env):
    _, keys, engine = env
    agent = enrolled_agent(keys, engine)
    with Session(engine, expire_on_commit=False) as s:
        c = svc.create_command(s, agent.dev, "inventory.refresh", {}, False, "admin")
        s.commit()
    out = handle(keys, engine, *agent.envelope("hello", {}))
    assert [o.kind for o in out] == ["policy", "server.heartbeat", "cmd"] and out[2].body["command_id"] == c.id


def test_tag_index_window(env):
    _, keys, engine = env
    agent = enrolled_agent(keys, engine)
    idx = svc.TagIndex(keys)
    with Session(engine, expire_on_commit=False) as s:
        idx.rebuild(s)
    e = p.epoch()
    assert idx.lookup(p.tag(agent.link, e)) == agent.dev
    assert idx.lookup(p.tag(agent.link, e - 1)) == agent.dev      # yesterday (clock skew / late will)
    assert idx.lookup(p.tag(agent.link, e + 1)) == agent.dev      # tomorrow (fast clock)
    assert idx.lookup(p.tag(agent.link, e - 8)) == agent.dev      # will sealed a week ago / slow clock
    assert idx.lookup(p.tag(agent.link, e - 31)) is None          # outside the window
    assert idx.current(agent.dev, p.b64e(agent.id.pub.box_pub)) == agent.tag


def test_device_with_wrong_clock_gets_replies_on_its_own_tag(env):
    """A PC whose clock is 3 days ahead (before it ever talked to the server) must still be served."""
    _, keys, engine = env
    agent = FakeAgent(keys, make_token(engine))
    skew = 3 * 86400
    agent.seq += 1
    body = {"sign_pub": p.b64e(agent.id.pub.sign_pub), "box_pub": p.b64e(agent.id.pub.box_pub), "token": agent.token}
    env_ = p.seal(agent.id, agent.server, p.make_message("enroll.request", body), t=p.T_ENROLL, src="", dst="server",
                  seq=agent.seq, now=int(time.time()) + skew)
    out = handle(keys, engine, p.Topics(keys.tenant).enroll, env_.to_json())
    assert out and out[0].kind == "enroll.status"
    their_tag = p.tag(agent.link, p.epoch(time.time() + skew))
    assert tags_for(keys).current(agent.dev, p.b64e(agent.id.pub.box_pub)) == their_tag
    # and its messages on that skewed tag are accepted once approved
    with Session(engine, expire_on_commit=False) as s:
        svc.approve_device(s, agent.dev, "admin", keys=keys)
        s.commit()
    agent.seq += 1
    m = p.seal(agent.id, agent.server, p.make_message("heartbeat", {"console_user": "skewed"}), t=p.T_MSG, src=their_tag,
               dst="server", seq=agent.seq, now=int(time.time()) + skew)
    handle(keys, engine, p.Topics(keys.tenant).up(their_tag), m.to_json())
    with Session(engine, expire_on_commit=False) as s:
        assert s.get(Device, agent.dev).console_user == "skewed"
