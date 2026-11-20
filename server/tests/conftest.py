import json
from pathlib import Path

import pytest
from sqlmodel import Session

from eam_server import protocol as p
from eam_server import services as svc
from eam_server.auth import hash_password
from eam_server.config import Settings, init_keys, load_keys
from eam_server.db import make_engine
from eam_server.models import User


@pytest.fixture()
def env(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("EAM_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("EAM_MQTT_ENABLED", "0")
    monkeypatch.setenv("EAM_PUBLIC_IP_DETECT", "0")
    monkeypatch.setenv("EAM_UPNP", "0")
    monkeypatch.delenv("EAM_KEK", raising=False)
    settings = Settings()
    init_keys(settings)
    keys = load_keys(settings)
    engine = make_engine(settings.db_path, keys.db_key)
    from eam_server import notify
    notify.configure(None)  # isolate push alerts per test (opt in by calling notify.configure)
    return settings, keys, engine


class FakeAgent:
    """Speaks the agent side of the protocol, like agent/internal/agent does."""

    def __init__(self, keys, token: str):
        self.id = p.Identity.generate()
        self.dev = p.device_id(self.id.pub.sign_pub)
        self.server = keys.identity.pub
        self.link = p.link_key(self.id, self.server.box_pub)
        self.topics = p.Topics(keys.tenant)
        self.token = token
        self.seq = 0
        self.in_seq = 0

    @property
    def tag(self) -> str:
        return p.tag(self.link, p.epoch())

    def envelope(self, kind: str, body: dict, t: str = p.T_MSG) -> tuple[str, bytes]:
        self.seq += 1
        src = "" if t == p.T_ENROLL else self.tag
        env = p.seal(self.id, self.server, p.make_message(kind, body), t=t, src=src, dst="server", seq=self.seq)
        topic = self.topics.enroll if t == p.T_ENROLL else self.topics.up(self.tag)
        return topic, env.to_json()

    def enroll(self, token: str | None = None):
        return self.envelope("enroll.request", {"sign_pub": p.b64e(self.id.pub.sign_pub), "box_pub": p.b64e(self.id.pub.box_pub),
                                                "token": token or self.token, "hostname": "PC-01", "serial": "SN123",
                                                "manufacturer": "Dell", "model": "Latitude", "os": "Windows 11 Pro"},
                             t=p.T_ENROLL)


@pytest.fixture()
def admin(env):
    _, _, engine = env
    with Session(engine, expire_on_commit=False) as s:
        u = User(username="admin", password_hash=hash_password("correct horse battery"), role="admin")
        s.add(u)
        s.commit()
        s.refresh(u)
        return u


def make_token(engine) -> str:
    with Session(engine, expire_on_commit=False) as s:
        tok, _ = svc.create_token(s, "test", "pytest", 30, None)
        s.commit()
    return tok


def seal_out(keys, engine, out: svc.Outgoing, agent: FakeAgent) -> dict:
    """Seal a server Outgoing like the MQTT worker would, and open it as the agent."""
    with Session(engine, expire_on_commit=False) as s:
        seq = svc.alloc_seq(s, out.device_id)
        s.commit()
    env = p.seal(keys.identity, agent.id.pub, p.make_message(out.kind, out.body), t=p.T_MSG, src="server",
                 dst=agent.tag, seq=seq)
    env2 = p.Envelope.parse(env.to_json())
    env2.verify(agent.server.sign_pub)
    assert env2.seq > agent.in_seq
    agent.in_seq = env2.seq
    return json.loads(env2.open(agent.id, agent.server.box_pub))
