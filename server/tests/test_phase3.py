"""Phase 3: file endpoint, transfers, rescue secrets, crypto-erase bookkeeping, NAT detection."""

import hashlib
import io
import json
import re

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from eam_server import endpoint as ep
from eam_server import protocol as p
from eam_server import services as svc
from eam_server.models import Blob, Command, Device, RecoveryKey, Rescue, Transfer
from eam_server.web import create_app

from .conftest import FakeAgent, make_token
from .test_web import csrf_of, login


def active_device(keys, engine) -> FakeAgent:
    agent = FakeAgent(keys, make_token(engine))
    tags = svc.TagIndex(keys)
    with Session(engine, expire_on_commit=False) as s:
        svc.handle_inbound(s, keys, p.Topics(keys.tenant), tags, *agent.enroll())
        svc.approve_device(s, agent.dev, "admin", keys=keys)
        s.commit()
    agent.tags = tags
    return agent


def send(keys, engine, agent, kind, body):
    with Session(engine, expire_on_commit=False) as s:
        out = svc.handle_inbound(s, keys, p.Topics(keys.tenant), agent.tags, *agent.envelope(kind, body))
        s.commit()
    return out


def test_push_transfer_token_and_endpoint(env, admin):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    data = b"installer bytes " * 10000
    with Session(engine, expire_on_commit=False) as s:
        blob = svc.store_blob(settings, keys, s, io.BytesIO(data), kind="push", filename="C:\\x\\setup.msi", actor="admin")
        c = svc.push_file(s, agent.dev, blob, "C:\\Users\\Public\\", True, False, "admin")
        s.commit()
        body = svc.cmd_body(c, keys.kek)
    stored = (settings.blob_dir / blob.id).read_bytes()
    assert b"installer bytes" not in stored  # encrypted at rest
    prm = body["params"]
    assert prm["dest"] == "C:\\Users\\Public\\setup.msi" and prm["sha256"] == hashlib.sha256(data).hexdigest()
    assert prm["token"] == ep.transfer_token(keys.kek, prm["transfer_id"])
    with Session(engine) as s:  # the token is derived, never stored
        assert prm["token"] not in json.dumps([t.model_dump(mode="json") for t in s.exec(select(Transfer)).all()])
        assert prm["token"] not in s.get(Command, c.id).params

    api = TestClient(ep.create_endpoint_app(settings, keys, engine))
    url = f"/v1/transfer/{prm['transfer_id']}"
    assert api.get(url).status_code == 404
    assert api.get(url, headers={"Authorization": "Bearer wrong"}).status_code == 404
    r = api.get(url, headers={"Authorization": f"Bearer {prm['token']}"})
    assert r.status_code == 200 and r.content == data and r.headers["x-eam-sha256"] == prm["sha256"]
    assert api.put(url, headers={"Authorization": f"Bearer {prm['token']}"}, content=b"x").status_code == 404  # wrong direction
    for _ in range(4):
        api.get(url, headers={"Authorization": f"Bearer {prm['token']}"})
    assert api.get(url, headers={"Authorization": f"Bearer {prm['token']}"}).status_code == 404  # max_uses = 5
    assert api.get("/docs").status_code == 404 and api.get("/v1/ping").json() == {"ok": True}


def test_rescue_to_server_and_secret_handling(env, admin):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    with Session(engine, expire_on_commit=False) as s:
        c = svc.start_rescue(s, settings, agent.dev, ["C:\\Users\\a\\Documents"], "server", False, "admin")
        s.commit()
        body = svc.cmd_body(c, keys.kek)
    prm = body["params"]
    zipdata = b"PK\x03\x04 pretend aes zip" * 100
    api = TestClient(ep.create_endpoint_app(settings, keys, engine))
    url = f"/v1/transfer/{prm['transfer_id']}"
    auth = {"Authorization": f"Bearer {prm['token']}"}
    bad = api.put(url, headers={**auth, "X-EAM-SHA256": "0" * 64}, content=zipdata)
    assert bad.status_code == 400
    r = api.put(url, headers={**auth, "X-EAM-SHA256": hashlib.sha256(zipdata).hexdigest()}, content=zipdata)
    assert r.status_code == 201, r.text
    assert api.put(url, headers={**auth, "X-EAM-SHA256": hashlib.sha256(zipdata).hexdigest()}, content=zipdata).status_code == 404

    send(keys, engine, agent, "cmd.result", {"command_id": c.id, "ok": True, "output": "rescued",
                                            "data": {"files": 3, "zip_bytes": len(zipdata), "password": "S3cretPassw0rdS3cretPass",
                                                     "sha256": hashlib.sha256(zipdata).hexdigest(), "target": "server"}})
    with Session(engine, expire_on_commit=False) as s:
        res = s.exec(select(Rescue)).one()
        cmd = s.get(Command, c.id)
    assert res.status == "uploaded" and res.files == 3 and res.blob_id
    assert "S3cretPassw0rd" not in cmd.result and "S3cretPassw0rd" not in res.secret_ct
    assert svc.open_rescue_secret(keys.kek, res) == {"password": "S3cretPassw0rdS3cretPass"}

    c2 = TestClient(create_app(settings, keys, engine))
    login(c2, "admin", "correct horse battery")
    page = c2.get(f"/devices/{agent.dev}?tab=data")
    assert page.status_code == 200 and "S3cretPassw0rd" not in page.text
    r = c2.post(f"/rescues/{res.id}/reveal", headers={"X-CSRF-Token": csrf_of(c2)})
    assert "S3cretPassw0rdS3cretPass" in r.text
    dl = c2.get(f"/rescues/{res.id}/download")
    assert dl.status_code == 200 and dl.content == zipdata


def test_crypto_wipe_destroys_escrowed_keys_only_after_success(env):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    send(keys, engine, agent, "escrow", {"volumes": [{"mount": "C:", "protector_id": "{A}", "recovery_password": "1" * 55},
                                                     {"mount": "D:", "protector_id": "{B}", "recovery_password": "2" * 55}]})
    with Session(engine, expire_on_commit=False) as s:
        dev = s.get(Device, agent.dev)
        dry = svc.create_command(s, agent.dev, "wipe.crypto", svc.confirm_wipe(dev, "", True, {"reboot": True}), True, "admin")
        real = svc.create_command(s, agent.dev, "wipe.crypto", svc.confirm_wipe(dev, "pc-01", False, {"reboot": True}), False, "admin")
        s.commit()
        assert json.loads(real.params)["confirm"] == agent.dev
        try:
            svc.confirm_wipe(dev, "wrong", False, {})
            raise AssertionError("wrong confirmation accepted")
        except ValueError:
            pass
    send(keys, engine, agent, "cmd.result", {"command_id": dry.id, "ok": True, "dry_run": True, "data": {"volumes": ["C:", "D:"]}})
    with Session(engine) as s:
        assert all(k.destroyed_at is None for k in s.exec(select(RecoveryKey)).all())
    send(keys, engine, agent, "cmd.result", {"command_id": real.id, "ok": True, "data": {"erased": ["C:"]}})
    with Session(engine) as s:
        keys_by_mount = {k.mount: k for k in s.exec(select(RecoveryKey)).all()}
    assert keys_by_mount["C:"].destroyed_at is not None and keys_by_mount["C:"].ciphertext == ""
    assert keys_by_mount["D:"].destroyed_at is None  # not reported erased: kept


def test_wipe_and_script_forms(env, admin):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    c = TestClient(create_app(settings, keys, engine))
    login(c, "admin", "correct horse battery")
    csrf = csrf_of(c)
    assert c.post(f"/devices/{agent.dev}/command", data={"action": "wipe.selective", "paths": "C:\\Users\\*\\Documents",
                                                        "confirm": "nope", "csrf": csrf}).status_code == 400
    r = c.post(f"/devices/{agent.dev}/command", data={"action": "wipe.selective", "paths": "C:\\Users\\*\\Documents",
                                                     "confirm": "PC-01", "overwrite": "true", "csrf": csrf})
    assert r.status_code == 200
    r = c.post(f"/devices/{agent.dev}/command", data={"action": "script.run", "shell": "cmd", "script": "ver\r\n",
                                                     "timeout_s": "5", "dry_run": "true", "csrf": csrf})
    assert r.status_code == 200
    # file.push / agent.update / fs.rescue are not accepted by the generic form (they need a transfer)
    assert c.post(f"/devices/{agent.dev}/command", data={"action": "file.push", "csrf": csrf}).status_code == 400
    with Session(engine) as s:
        cmds = {x.action: json.loads(x.params) for x in s.exec(select(Command)).all()}
    assert cmds["wipe.selective"] == {"paths": ["C:\\Users\\*\\Documents"], "overwrite": True, "confirm": agent.dev}
    assert cmds["script.run"] == {"shell": "cmd", "script": "ver\n", "timeout_s": 10}
    for tab in ("files", "data"):
        assert c.get(f"/devices/{agent.dev}?tab={tab}").status_code == 200
    # agent build upload + per-device update + settings page
    r = c.post("/builds", data={"version": "9.9.9", "csrf": csrf}, files={"file": ("eam-agent.exe", b"MZ fake build", "application/octet-stream")},
               follow_redirects=False)
    assert r.status_code == 303
    with Session(engine) as s:
        build = s.exec(select(Blob).where(Blob.kind == "update")).one()
    assert c.post(f"/devices/{agent.dev}/update", data={"build_id": build.id, "dry_run": "true", "csrf": csrf},
                  follow_redirects=False).status_code == 303
    page = c.get("/settings")
    assert page.status_code == 200 and "9.9.9" in page.text and re.search(r"[0-9a-f]{64}", page.text)


def test_cancel_of_delivered_command_reaches_agent(env):
    settings, keys, engine = env
    agent = active_device(keys, engine)
    with Session(engine, expire_on_commit=False) as s:
        c = svc.create_command(s, agent.dev, "script.run", {"script": "sleep 100"}, False, "admin")
        svc.mark_sent(c)
        s.add(c)
        s.commit()
        assert svc.cancel_command(s, c.id, "admin")
        s.commit()
        follow = s.exec(select(Command).where(Command.action == "cancel")).one()
    assert json.loads(follow.params) == {"command_id": c.id}


def test_nat_classification_and_upnp_parsing():
    assert ep.classify_nat("203.0.113.5", None) == "unknown"
    assert ep.classify_nat("203.0.113.5", "100.70.1.2") == "cgnat"
    assert ep.classify_nat("203.0.113.5", "192.168.1.10") == "double_nat"
    assert ep.classify_nat("203.0.113.5", "198.51.100.7") == "mismatch"
    assert ep.classify_nat("203.0.113.5", "203.0.113.5") == "ok"
    desc = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device>
      <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>"""
    assert ep.parse_igd_description(desc, "http://192.168.1.1:5000/rootDesc.xml") == [
        ("urn:schemas-upnp-org:service:WANIPConnection:1", "http://192.168.1.1:5000/ctl/IPConn")]
    soap = b"<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>100.64.3.4</NewExternalIPAddress>" \
           b"</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
    assert ep.parse_external_ip(soap) == "100.64.3.4"
    cfg = {"enabled": True, "host": "", "port": 9443}
    assert ep.compute_public(cfg, {"public_ip": "203.0.113.5"}, "ab" * 32) == {"url": "https://203.0.113.5:9443", "cert_sha256": "ab" * 32}
    assert ep.compute_public({**cfg, "host": "eam.example.org"}, {}, "x")["url"] == "https://eam.example.org:9443"
    assert ep.compute_public({**cfg, "enabled": False}, {"public_ip": "203.0.113.5"}, "x") is None


def test_heartbeat_carries_endpoint(env):
    settings, keys, engine = env
    fp = ep.ensure_cert(settings)
    mgr = ep.EndpointManager(settings, engine, fp)
    with Session(engine) as s:
        ep.set_config(s, {"enabled": True, "host": "10.0.0.5", "port": 18443})
        s.commit()
    assert mgr.refresh() is True
    with Session(engine) as s:
        hb = svc.server_heartbeat_body(s)
    assert hb["endpoint"] == {"url": "https://10.0.0.5:18443", "cert_sha256": fp}
    assert mgr.refresh() is False  # unchanged
