import json
import re
from pathlib import Path

from fastapi.testclient import TestClient
from sqlmodel import Session

from eam_server import services as svc
from eam_server.auth import hash_password
from eam_server.i18n import catalog
from eam_server.models import ROLES, User
from eam_server.web import create_app

from .conftest import FakeAgent, make_token

TEMPLATES = Path(__file__).resolve().parents[1] / "eam_server" / "templates"


def client_for(env):
    settings, keys, engine = env
    return TestClient(create_app(settings, keys, engine))


def login(c: TestClient, user: str, pw: str):
    page = c.get("/login")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r = c.post("/login", data={"username": user, "password": pw, "csrf": csrf, "next": "/devices"}, follow_redirects=False)
    return r, csrf


def csrf_of(c: TestClient) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', c.get("/devices").text).group(1)


def test_login_required_and_bad_password(env, admin):
    c = client_for(env)
    assert c.get("/devices", follow_redirects=False).status_code == 303
    r, _ = login(c, "admin", "wrong")
    assert r.status_code == 401


def test_csrf_required(env, admin):
    c = client_for(env)
    login(c, "admin", "correct horse battery")
    r = c.post("/tokens", data={"label": "x"})
    assert r.status_code == 403


def test_admin_pages_and_token_flow(env, admin):
    settings, keys, engine = env
    c = client_for(env)
    r, _ = login(c, "admin", "correct horse battery")
    assert r.status_code == 303
    for path in ("/devices", "/enrollments", "/tokens", "/users", "/audit", "/settings"):
        assert c.get(path).status_code == 200, path
    csrf = csrf_of(c)
    r = c.post("/tokens", data={"label": "rollout", "expires_days": 7, "max_uses": 0, "csrf": csrf})
    assert r.status_code == 200
    cfg = json.loads(re.search(r'<textarea id="agentcfg"[^>]*>(.*?)</textarea>', r.text, re.S).group(1).replace("&#34;", '"'))
    assert cfg["tenant"] == keys.tenant and cfg["server_sign_pub"] == keys.sign_pub_b64 and cfg["enroll_token"]


def test_viewer_cannot_act(env, admin):
    _, keys, engine = env
    with Session(engine, expire_on_commit=False) as s:
        s.add(User(username="v", password_hash=hash_password("viewer password"), role="viewer"))
        s.commit()
    agent = FakeAgent(keys, make_token(engine))
    from eam_server import protocol as p
    with Session(engine, expire_on_commit=False) as s:
        svc.handle_inbound(s, keys, p.Topics(keys.tenant), svc.TagIndex(keys), *agent.enroll())
        s.commit()
    c = client_for(env)
    login(c, "v", "viewer password")
    csrf = csrf_of(c)
    assert c.get(f"/devices/{agent.dev}").status_code == 200
    assert c.post(f"/devices/{agent.dev}/approve", data={"csrf": csrf}).status_code == 403
    assert c.get("/users").status_code == 403
    assert c.get("/tokens").status_code == 403


def test_device_tabs_render(env, admin):
    _, keys, engine = env
    from eam_server import protocol as p
    agent = FakeAgent(keys, make_token(engine))
    tags = svc.TagIndex(keys)
    with Session(engine, expire_on_commit=False) as s:
        svc.handle_inbound(s, keys, p.Topics(keys.tenant), tags, *agent.enroll())
        svc.approve_device(s, agent.dev, "admin", keys=keys)
        s.commit()
        svc.handle_inbound(s, keys, p.Topics(keys.tenant), tags, *agent.envelope("inventory", {
            "hardware": {"disks": [{"model": "NVMe", "size_bytes": 512 << 30}]}, "os": {"hostname": "PC"},
            "software": [{"name": "Office"}], "users": {"local": [{"name": "alice"}]}, "network": {"adapters": [{"ips": ["10.0.0.2"]}]},
            "bitlocker": [{"mount": "C:", "protectors": [{"id": "{X}", "type": "Tpm"}]}], "tpm": {"present": True}}))
        s.commit()
    c = client_for(env)
    login(c, "admin", "correct horse battery")
    for tab in ("overview", "hardware", "software", "users", "network", "bitlocker", "commands", "events"):
        r = c.get(f"/devices/{agent.dev}?tab={tab}")
        assert r.status_code == 200, tab
    csrf = csrf_of(c)
    r = c.post(f"/devices/{agent.dev}/command", data={"action": "ping", "csrf": csrf})
    assert r.status_code == 200 and "Ping" in r.text
    assert c.post(f"/devices/{agent.dev}/command", data={"action": "wipe.crypto", "csrf": csrf}).status_code == 400
    # phase 2 actions carry params; dry-run flag is kept
    r = c.post(f"/devices/{agent.dev}/command", data={"action": "lock.recovery", "text": "call IT", "reboot": "true",
                                                     "dry_run": "true", "csrf": csrf})
    assert r.status_code == 200 and "dry-run" in r.text
    assert c.post(f"/devices/{agent.dev}/command", data={"action": "message.show", "csrf": csrf}).status_code == 400
    r = c.post(f"/devices/{agent.dev}/lost-mode", data={"dry_run": "true", "csrf": csrf})
    assert r.status_code == 200
    with Session(engine) as s:
        from eam_server.models import Command, Device
        acts = [(x.action, x.dry_run, json.loads(x.params)) for x in s.exec(__import__("sqlmodel").select(Command)
                .where(Command.device_id == agent.dev).order_by(Command.created_at)).all()]
        assert ("lock.recovery", True, {"notice": "call IT", "reboot": True}) in acts
        assert acts[-2][0] == "lock.os" and acts[-1][0] in ("lock.recovery", "power.shutdown") and acts[-1][1]
        assert s.get(Device, agent.dev).status == "active"  # dry-run lost mode does not mark it lost
    # Chinese UI
    c.get("/lang/zh")
    assert "设备" in c.get("/devices").text


def test_translations_complete():
    """Every key used in templates (static or from the known dynamic families) exists in every catalog."""
    keys = set()
    for f in TEMPLATES.glob("*.html"):
        keys |= set(re.findall(r"\bt\('([a-z_.0-9]+)'", f.read_text()))
        keys |= set(re.findall(r"\('[a-z]*', '([a-z]+\.[a-z_.]+)'\)", f.read_text()))  # (filter, label) tuples
    keys = {k for k in keys if not k.endswith(".")}
    keys |= {f"role.{r}" for r in ROLES} | {f"action.{a}" for a in svc.ACTION_ROLES}
    keys |= {f"status.{s}" for s in ("pending", "active", "lost", "rejected", "retired")}
    keys |= {f"cmdstatus.{s}" for s in ("queued", "sent", "acked", "succeeded", "failed", "expired", "cancelled")}
    keys |= {f"tab.{t}" for t in ("overview", "hardware", "software", "users", "network", "bitlocker", "commands", "events",
                                  "files", "data")}
    keys |= {f"{w}.{x}" for w in svc.WIPE_ACTIONS for x in ("summary", "help")}
    keys |= {f"rescue.status.{x}" for x in ("pending", "uploaded", "failed")} | {f"rescue.target.{x}" for x in svc.RESCUE_TARGETS}
    keys |= {f"script.shell.{x}" for x in svc.SCRIPT_SHELLS}
    keys |= {f"endpoint.nat.{x}" for x in ("cgnat", "double_nat", "mismatch")}
    keys |= {f"endpoint.nat_short.{x}" for x in ("ok", "cgnat", "double_nat", "mismatch", "unknown")}
    keys |= {f"cap.{c}" for c in ("bitlocker", "tpm", "mdm_wipe")} | {"error.403", "error.404", "users.invalid", "users.exists"}
    keys |= {f"ago.{u}" for u in ("now", "m", "h", "d")} | {"lockstate.os", "lockstate.recovery"}
    for lang in ("en", "zh"):
        missing = sorted(k for k in keys if k not in catalog(lang))
        assert not missing, f"{lang}: {missing}"
