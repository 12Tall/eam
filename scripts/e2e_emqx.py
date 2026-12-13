"""End-to-end test with a private EMQX broker: per-device sign-in and topic ACLs via the EAM server.

    make e2e-emqx            (or: uv run --project server python scripts/e2e_emqx.py)

Real EMQX 5 (TLS only) asks the server's /mqtt/auth and /mqtt/acl hooks. Checks: the server signs in
as superuser; the agent signs in with its tag + link-key password and works (enroll, approval,
inventory, commands, will); a wrong password for a known tag, anonymous clients and malformed client
ids are refused; an unknown (enrolling) client can neither read another device's topic nor publish
into it nor subscribe to "#"."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import paho.mqtt.client as mqtt
from paho.mqtt.reasoncodes import ReasonCode

sys.path.insert(0, str(Path(__file__).parent))
import devtls  # noqa: E402
import emqx_conf  # noqa: E402
from winvm_test3 import lan_ip  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BROKER_PORT, HTTP_PORT = 18831, 18096
CONTAINER = "eam-e2e-emqx"
IMAGE = os.environ.get("EAM_EMQX_IMAGE", "emqx/emqx:5.8.6")
ADMIN_PW = "e2e-emqx-admin-password"


def step(msg: str) -> None:
    print(f"\n=== {msg}", flush=True)


def wait_for(desc, fn, timeout=60.0, every=0.5):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        try:
            last = fn()
            if last:
                print(f"  ok: {desc}")
                return last
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(every)
    raise SystemExit(f"FAILED waiting for {desc} (last: {last!r})")


def mqtt_try(tls: Path, username: str | None, password: str | None, client_id: str, actions=()):
    """Connect; return (connack reason, {action: reason}) using MQTT 5."""
    res: dict = {"connack": None}
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5)
    c.tls_set(ca_certs=str(tls / "ca.crt"))
    if username is not None:
        c.username_pw_set(username, password)
    c.on_connect = lambda cl, u, f, rc, props: res.__setitem__("connack", rc)
    c.on_subscribe = lambda cl, u, mid, rcs, props: res.__setitem__(("sub", mid), rcs[0])
    c.on_publish = lambda cl, u, mid, rc, props: res.__setitem__(("pub", mid), rc)
    c.on_disconnect = lambda cl, u, f, rc, props: res.setdefault("disconnect", rc)
    try:
        c.connect("127.0.0.1", BROKER_PORT)
    except Exception as e:  # noqa: BLE001
        return f"error {e}", {}
    c.loop_start()
    deadline = time.time() + 10
    while res["connack"] is None and time.time() < deadline and "disconnect" not in res:
        time.sleep(0.1)
    out = {}
    if res["connack"] is not None and not res["connack"].is_failure:
        for kind, topic in actions:
            if kind == "sub":
                _, mid = c.subscribe(topic, qos=1)
            else:
                mid = c.publish(topic, b"x" * 10, qos=1).mid
            deadline = time.time() + 10
            while (kind, mid) not in res and time.time() < deadline:
                time.sleep(0.1)
            out[(kind, topic)] = res.get((kind, mid))
    c.loop_stop()
    c.disconnect()
    rc = res["connack"]
    return (rc.getName() if isinstance(rc, ReasonCode) else rc), out


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="eam-e2e-emqx-"))
    procs: list[subprocess.Popen] = []
    ip = lan_ip()
    print("workdir", work, "host", ip)
    try:
        step("build agent (linux, simulated platform)")
        agent_bin = work / "bin" / "eam-agent"
        subprocess.run(["go", "build", "-o", str(agent_bin), "./cmd/eam-agent"], cwd=ROOT / "agent", check=True)

        step("start EMQX (TLS only, HTTP authn + authz -> EAM server)")
        tls = devtls.ensure(work / "tls")
        hook_secret = secrets.token_urlsafe(24)
        conf = emqx_conf.render(f"http://{ip}:{HTTP_PORT}", hook_secret, work / "emqx.conf")
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{BROKER_PORT}:8883",
                        "-v", f"{conf}:/opt/emqx/etc/emqx.conf:ro", "-v", f"{tls}:/tls:ro", IMAGE], check=True, capture_output=True)

        step("server: broker account (superuser) + hooks; agent configs use eam-hmac sign-in")
        server_pw = secrets.token_urlsafe(18)
        env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=f"mqtts://127.0.0.1:{BROKER_PORT}",
                   EAM_BROKER_CA=str(tls / "ca.crt"), EAM_BROKER_USERNAME="eam-server", EAM_BROKER_PASSWORD=server_pw,
                   EAM_BROKER_HOOK_SECRET=hook_secret, EAM_AGENT_BROKER_AUTH="eam-hmac",
                   EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_HOST=ip, EAM_HTTP_PORT=str(HTTP_PORT),
                   EAM_ENDPOINT_ENABLED="0", EAM_PUBLIC_IP_DETECT="0", EAM_UPNP="0")
        py = [sys.executable, "-m", "eam_server"]
        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True)
        cfg_path = work / "eam-agent.json"
        subprocess.run(py + ["create-token", "--label", "emqx", "--out", str(cfg_path)], env=env, cwd=ROOT / "server", check=True)
        assert json.loads(cfg_path.read_text()).get("broker_auth") == "eam-hmac"
        slog = open(work / "server.log", "w")
        procs.append(subprocess.Popen(py + ["serve"], env=env, cwd=ROOT / "server", stdout=slog, stderr=slog))
        base = f"http://{ip}:{HTTP_PORT}"
        wait_for("server signed in to EMQX as superuser", lambda: httpx.get(base + "/healthz").json()["mqtt"], timeout=90, every=1)
        assert httpx.post(base + "/mqtt/auth", json={"username": "eam-server", "password": server_pw}).status_code == 404, \
            "hook answered without the secret"

        step("agent signs in with tag + link-key password, enrolls, gets approved, works")
        alog = open(work / "agent.log", "a")
        agent = subprocess.Popen([str(agent_bin), "run", "--config", str(cfg_path), "--data-dir", str(work / "agent")],
                                 env=dict(os.environ, EAM_NO_GEO="1"), stdout=alog, stderr=alog)
        procs.append(agent)
        c = httpx.Client(base_url=base, follow_redirects=True)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
        r = c.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf": csrf, "next": "/devices"})
        csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
        dev_id = wait_for("device appears in enrollments",
                          lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1))
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        page = lambda tab="overview": c.get(f"/devices/{dev_id}?tab={tab}").text  # noqa: E731
        wait_for("inventory received over the private broker", lambda: "Simulated Office" in page("software"))
        c.post(f"/devices/{dev_id}/command", data={"action": "ping", "csrf": csrf})
        wait_for("ping round trip", lambda: "pong" in c.get(f"/devices/{dev_id}/commands").text)

        step("the broker refuses what it should")
        sys.path.insert(0, str(ROOT / "server"))
        os.environ["EAM_DATA_DIR"] = env["EAM_DATA_DIR"]
        from eam_server import protocol as p  # noqa: PLC0415
        from eam_server.config import Settings, load_keys  # noqa: PLC0415
        keys = load_keys(Settings())
        from sqlmodel import Session  # noqa: PLC0415
        from eam_server.db import make_engine  # noqa: PLC0415
        from eam_server.models import Device  # noqa: PLC0415
        with Session(make_engine(Settings().db_path, keys.db_key)) as s:
            dev = s.get(Device, dev_id)
        victim = p.tag(p.link_key(keys.identity, p.b64d(dev.box_pub)), p.epoch())
        prefix = p.Topics(keys.tenant).prefix
        stranger = "".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(24))

        rc, _ = mqtt_try(tls, None, None, "eam-" + stranger)
        print("     anonymous:", rc)
        assert rc != "Success", "anonymous client accepted"
        rc, _ = mqtt_try(tls, victim, "wrong-password", "eam-" + victim)
        print("     victim's tag, wrong password:", rc)
        assert rc != "Success", "known tag accepted with a wrong password"
        rc, _ = mqtt_try(tls, stranger, "x", "not-eam-" + stranger)
        print("     client id not matching the username:", rc)
        assert rc != "Success"
        rc, acts = mqtt_try(tls, stranger, "x", "eam-" + stranger, actions=[
            ("sub", f"{prefix}/t/{victim}/down"), ("sub", "#"), ("pub", f"{prefix}/t/{victim}/up"),
            ("sub", f"{prefix}/t/{stranger}/down"), ("pub", f"{prefix}/enroll")])
        names = {f"{prefix}/t/{victim}/down": "sub other device's down", "#": "sub #", f"{prefix}/t/{victim}/up": "pub other device's up",
                 f"{prefix}/t/{stranger}/down": "sub own down", f"{prefix}/enroll": "pub enroll"}
        print("     unknown (enrolling) client:", rc, {names[k[1]]: str(v) for k, v in acts.items()})
        assert rc == "Success", "an enrolling client must be able to connect"
        denied = lambda v: v is not None and (getattr(v, "is_failure", False) or (isinstance(v, int) and v >= 0x80))  # noqa: E731
        assert denied(acts[("sub", f"{prefix}/t/{victim}/down")]), "could subscribe to another device's topic"
        assert denied(acts[("sub", "#")]), "could subscribe to #"
        assert denied(acts[("pub", f"{prefix}/t/{victim}/up")]), "could publish into another device's topic"
        assert not denied(acts[("sub", f"{prefix}/t/{stranger}/down")]), "own down topic refused"
        assert not denied(acts[("pub", f"{prefix}/enroll")]), "enroll topic refused"
        print("  ok: anonymous / wrong password / foreign client id refused; foreign topics and # denied")

        step("will message still works through the ACL (kill -> offline)")
        agent.kill()
        agent.wait(5)
        wait_for("device offline via its will", lambda: 'dot off' in page() and "offline" in page("events"), timeout=120, every=2)
        print("\nE2E (private EMQX) PASSED")
        return 0
    finally:
        for pr in procs:
            if pr.poll() is None:
                pr.terminate()
                try:
                    pr.wait(5)
                except subprocess.TimeoutExpired:
                    pr.kill()
        if os.environ.get("KEEP") == "1":
            print("kept", work, "and container", CONTAINER)
        else:
            subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
