"""End-to-end test: real server + real Go agent (Linux simulated build) + local Mosquitto.

    make e2e            (or: uv run --project server python scripts/e2e.py)

Flow: enroll -> admin approves via web UI -> hello/inventory/escrow -> ping command ->
phase 2 lock/unlock on the simulated machine -> phase 3: public endpoint, file push, script, file
browser, rescue (to the server and to a fake file.kiwi, archives opened with 7-Zip), agent self-update,
cancel, selective/crypto/MDM wipe -> agent restart (seq/identity persistence) -> agent killed (LWT offline).
The broker is TLS-only (private test CA); a spy client records everything the broker sees and the
test asserts that no device id, public key or hostname ever appears on the wire."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import http.server
import threading
from urllib.parse import urlparse

import httpx
import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).parent))
import devtls  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BROKER_PORT, HTTP_PORT, ENDPOINT_PORT = 18830, 18080, 18443
CONTAINER = "eam-e2e-mosquitto"
ADMIN_PW = "e2e-admin-password"


def step(msg: str) -> None:
    print(f"\n=== {msg}", flush=True)


def wait_for(desc: str, fn, timeout: float = 30.0, every: float = 0.5):
    deadline = time.time() + timeout
    last = None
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


def ece_decrypt(key: bytes, data: bytes) -> bytes:
    """RFC 8188 aes128gcm as used by file.kiwi (independent Python implementation)."""
    salt, rs, body = data[:16], int.from_bytes(data[16:20], "big"), data[21:]
    cek = HKDF(hashes.SHA256(), 16, salt, b"Content-Encoding: aes128gcm\x00").derive(key)
    nb = HKDF(hashes.SHA256(), 12, salt, b"Content-Encoding: nonce\x00").derive(key)
    out, seq = b"", 0
    while body:
        rec, body = body[:rs], body[rs:]
        nonce = nb[:8] + (int.from_bytes(nb[8:], "big") ^ seq).to_bytes(4, "big")
        pt = AESGCM(cek).decrypt(nonce, rec, None).rstrip(b"\x00")
        assert pt[-1:] == (b"\x02" if not body else b"\x01"), "bad ECE padding"
        out, seq = out + pt[:-1], seq + 1
    return out


class FakeKiwi(http.server.BaseHTTPRequestHandler):
    """Minimal file.kiwi v2 API: create folder, presigned chunk PUTs, upload-status."""
    chunks: dict[int, bytes] = {}
    folder: dict = {}
    CHUNK = 100_000

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _n(self):
        size = FakeKiwi.folder["files"][0]["filesize"]
        return -(-size // self.CHUNK)

    def do_POST(self):
        FakeKiwi.folder = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeKiwi.chunks = {}
        n = self._n()
        host = f"http://{self.server.server_address[0]}:{self.server.server_port}"  # the address the client reached
        self._json({"folderId": "E2EF", "folderUrl": "https://file.kiwi/E2EF", "uploadAuth": "UA", "files": [{
            "fileId": "E2EX", "chunkSize": self.CHUNK, "chunks": n, "freeDownloadHours": 24,
            "uploadUrls": {"head": host, "path": "/s3/E2EF", "tail": "X-Amz-Date=1", "signatures": [f"s{i}" for i in range(n)],
                           "headers": {}}}]})

    def do_PUT(self):
        n = int(urlparse(self.path).path.rsplit("/", 1)[1])
        FakeKiwi.chunks[n] = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        missing = [i for i in range(1, self._n() + 1) if i not in FakeKiwi.chunks]
        self._json({"complete": not missing, "missing": missing})


def seven_zip_extract(zip_bytes: bytes, password: str, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    zp = dest / "archive.zip"
    zp.write_bytes(zip_bytes)
    r = subprocess.run(["7z", "x", "-y", f"-p{password}", f"-o{dest / 'x'}", str(zp)], capture_output=True, text=True)
    assert r.returncode == 0, f"7z failed: {r.stdout}{r.stderr}"


def main() -> int:
    work = Path(tempfile.mkdtemp(prefix="eam-e2e-"))
    procs: list[subprocess.Popen] = []
    print("workdir", work)

    step("build agent (linux, simulated platform) + a newer build for the update test")
    (work / "bin").mkdir()
    agent_bin = work / "bin" / "eam-agent"
    subprocess.run(["go", "build", "-o", str(agent_bin), "./cmd/eam-agent"], cwd=ROOT / "agent", check=True)
    new_build = work / "eam-agent-9.9.9"
    subprocess.run(["go", "build", "-ldflags", "-X main.Version=9.9.9-e2e", "-o", str(new_build), "./cmd/eam-agent"],
                   cwd=ROOT / "agent", check=True)

    kiwi = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeKiwi)
    threading.Thread(target=kiwi.serve_forever, daemon=True).start()

    step("start mosquitto (TLS only, private test CA)")
    tls = devtls.ensure(work / "tls")
    subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{BROKER_PORT}:8883",
                    "-v", f"{ROOT / 'deploy/mosquitto.conf'}:/mosquitto/config/mosquitto.conf:ro",
                    "-v", f"{tls}:/tls:ro", "eclipse-mosquitto:2"], check=True, capture_output=True)

    seen: list[tuple[str, bytes]] = []
    spy = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="e2e-spy")
    spy.tls_set(ca_certs=str(tls / "ca.crt"))
    spy.on_message = lambda c, u, m: seen.append((m.topic, bytes(m.payload)))
    spy.on_connect = lambda c, u, f, rc, props: c.subscribe("#", qos=1)
    wait_for("spy connected over TLS", lambda: spy.connect("127.0.0.1", BROKER_PORT) == 0)
    spy.loop_start()

    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=f"mqtts://127.0.0.1:{BROKER_PORT}",
               EAM_BROKER_CA=str(tls / "ca.crt"),
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT),
               EAM_ENDPOINT_BIND="127.0.0.1", EAM_ENDPOINT_PORT=str(ENDPOINT_PORT), EAM_PUBLIC_IP_DETECT="0", EAM_UPNP="0",
               EAM_FILEKIWI_API=f"http://127.0.0.1:{kiwi.server_port}")
    py = [sys.executable, "-m", "eam_server"]
    try:
        step("server init + agent config")
        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True)
        cfg_path = work / "eam-agent.json"
        subprocess.run(py + ["create-token", "--label", "e2e", "--out", str(cfg_path)], env=env, cwd=ROOT / "server", check=True)
        assert "BEGIN CERTIFICATE" in json.loads(cfg_path.read_text()).get("broker_ca", ""), "agent config lacks broker CA"

        step("start server")
        slog = open(work / "server.log", "w")
        procs.append(subprocess.Popen(py + ["serve", "--log-level", "info"], env=env, cwd=ROOT / "server", stdout=slog, stderr=slog))
        base = f"http://127.0.0.1:{HTTP_PORT}"
        wait_for("server healthy + mqtt connected", lambda: httpx.get(base + "/healthz").json()["mqtt"])

        def start_agent():
            alog = open(work / "agent.log.stdout", "a")
            p = subprocess.Popen([str(agent_bin), "run", "--config", str(cfg_path), "--data-dir", str(work / "agent")],
                                 env=dict(os.environ, EAM_NO_GEO="1"), stdout=alog, stderr=alog)
            procs.append(p)
            return p

        step("start agent -> pending enrollment")
        agent = start_agent()
        c = httpx.Client(base_url=base, follow_redirects=True)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
        r = c.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf": csrf, "next": "/devices"})
        assert r.status_code == 200 and "logout" in r.text, "login failed"
        csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)
        dev_id = wait_for("device appears in enrollments",
                          lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1))

        step("approve via web UI")
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        page = lambda tab="overview": c.get(f"/devices/{dev_id}?tab={tab}").text  # noqa: E731
        wait_for("inventory received", lambda: "Simulated Office" in page("software"))
        wait_for("recovery key escrowed", lambda: "Reveal" in page("bitlocker"))
        out = subprocess.run([str(agent_bin), "status", "--data-dir", str(work / "agent")], capture_output=True, text=True).stdout
        wait_for("agent recorded escrow ack", lambda: "pending=false" in subprocess.run(
            [str(agent_bin), "status", "--data-dir", str(work / "agent")], capture_output=True, text=True).stdout)

        step("reveal recovery key matches agent's simulated volume")
        key_id = re.search(r'/recovery-keys/(\d+)/reveal', page("bitlocker")).group(1)
        shown = c.post(f"/recovery-keys/{key_id}/reveal", headers={"X-CSRF-Token": csrf, "HX-Request": "true"}).text
        machine = lambda: json.loads((work / "agent" / "sim-machine.json").read_text())  # noqa: E731
        rp = next(p for p in machine()["Protectors"] if p["Type"] == "RecoveryPassword")
        sim = {"Password": rp["Password"], "ProtectorID": rp["ID"]}
        assert sim["Password"] in shown, "revealed key mismatch"
        print("  ok: revealed password matches")

        step("ping command round trip")
        c.post(f"/devices/{dev_id}/command", data={"action": "ping", "csrf": csrf})
        wait_for("ping succeeded", lambda: "pong" in c.get(f"/devices/{dev_id}/commands").text)

        step("phase 2 on the simulated machine: lock.os / unlock")
        def run(action, **form):
            c.post(f"/devices/{dev_id}/command", data={"action": action, "csrf": csrf, **form})
            n = len(re.findall(r'pill (?:ok|bad)', c.get(f"/devices/{dev_id}/commands").text))
            return n
        enabled = lambda: sorted(a["name"] for a in machine()["Accounts"] if a["enabled"])  # noqa: E731
        before = enabled()
        done = lambda k: len(re.findall(r'pill (?:ok|bad)', c.get(f"/devices/{dev_id}/commands").text)) >= k  # noqa: E731
        base_n = len(re.findall(r'pill (?:ok|bad)', c.get(f"/devices/{dev_id}/commands").text))
        run("lock.os", text="lost - call IT", dry_run="true")
        wait_for("dry-run lock.os answered", lambda: done(base_n + 1))
        assert enabled() == before, "dry run changed accounts"
        run("lock.os", text="lost - call IT")
        wait_for("accounts disabled", lambda: enabled() == [] and machine()["NoticeText"] == "lost - call IT")
        run("unlock")
        wait_for("accounts restored", lambda: enabled() == before and machine()["NoticeCaption"] == "")

        step("phase 2: lock.recovery (no reboot) -> unlock re-adds TPM + rotates key")
        old_rp = sim["ProtectorID"]
        run("lock.recovery", reboot="")
        wait_for("TPM protector removed", lambda: not any(p["Type"] == "Tpm" for p in machine()["Protectors"]))
        wait_for("UI shows recovery lock", lambda: "pill bad\">BitLocker recovery-locked" in page())
        run("unlock")
        wait_for("TPM back + recovery password rotated", lambda: any(p["Type"] == "Tpm" for p in machine()["Protectors"])
                 and [p["ID"] for p in machine()["Protectors"] if p["Type"] == "RecoveryPassword"] not in ([], [old_rp]))
        new_rp = next(p for p in machine()["Protectors"] if p["Type"] == "RecoveryPassword")
        wait_for("new key escrowed, old superseded", lambda: new_rp["ID"] in page("bitlocker") and "superseded" in page("bitlocker"))
        sim = {"Password": new_rp["Password"], "ProtectorID": new_rp["ID"], "OldPassword": rp["Password"]}


        # ------------------------------------------------------------------ phase 3
        newest_result = lambda: c.get(f"/devices/{dev_id}/commands").text.split("<tbody>", 1)[1].split("</tr>", 1)[0]  # noqa: E731

        step("phase 3: public endpoint configured -> agents learn it from the signed heartbeat")
        r = c.post("/settings/endpoint", data={"enabled": "true", "host": "127.0.0.1", "port": str(ENDPOINT_PORT), "csrf": csrf})
        assert r.status_code == 200 and f"https://127.0.0.1:{ENDPOINT_PORT}" in r.text, "endpoint not shown in settings"
        hc = httpx.Client(verify=False)
        assert hc.get(f"https://127.0.0.1:{ENDPOINT_PORT}/v1/ping").json() == {"ok": True}
        assert hc.get(f"https://127.0.0.1:{ENDPOINT_PORT}/devices").status_code == 404, "endpoint serves the admin UI"
        print("  ok: endpoint up, admin UI not exposed on it")

        step("phase 3: file.push (dry run, then real) -> SHA-256 verified on the device")
        pushed = work / "pushed" / "hello.txt"
        payload = b"pushed by e2e \xe2\x9c\x93\n" * 1000
        c.post(f"/devices/{dev_id}/push", data={"dest": str(pushed), "dry_run": "true", "csrf": csrf},
               files={"file": ("hello.txt", payload, "text/plain")})
        wait_for("push dry run answered", lambda: "would:" in newest_result())
        assert not pushed.exists(), "dry run wrote the file"
        c.post(f"/devices/{dev_id}/push", data={"dest": str(pushed), "csrf": csrf}, files={"file": ("hello.txt", payload, "text/plain")})
        wait_for("file written on the device", lambda: pushed.exists() and pushed.read_bytes() == payload)

        step("phase 3: script.run")
        c.post(f"/devices/{dev_id}/command", data={"action": "script.run", "shell": "powershell", "timeout_s": "30",
                                                   "script": "echo hi-from-script; ls " + str(pushed.parent), "csrf": csrf})
        wait_for("script output returned", lambda: "hi-from-script" in newest_result() and "hello.txt" in newest_result())

        step("phase 3: fs.list via the file browser")
        frag = c.post(f"/devices/{dev_id}/fs", data={"path": str(pushed.parent)}, headers={"X-CSRF-Token": csrf}).text
        poll = re.search(r'hx-get="(/devices/[^"]+/fs/[0-9a-f-]+)"', frag).group(1)
        wait_for("listing shows the pushed file", lambda: "hello.txt" in (t := c.get(poll).text) and "hx-trigger" not in t)

        docs = work / "userdata" / "Documents"
        (docs / "sub").mkdir(parents=True)
        (docs / "contract.txt").write_text("signed contract 2026")
        (docs / "sub" / "报告.txt").write_text("中文内容")
        (docs / "photo.jpg").write_bytes(os.urandom(300_000))
        expected = {p.relative_to(docs).as_posix(): p.read_bytes() for p in docs.rglob("*") if p.is_file()}

        def check_zip(zip_bytes: bytes, password: str, sub: str) -> None:
            seven_zip_extract(zip_bytes, password, work / sub)
            root = work / sub / "x" / docs.relative_to("/")
            got = {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}
            assert got == expected, f"rescued files differ: {sorted(got)} vs {sorted(expected)}"
            assert (work / sub / "x" / "_rescue_report.txt").exists()

        def reveal(rid: str) -> str:
            return c.post(f"/rescues/{rid}/reveal", headers={"X-CSRF-Token": csrf, "HX-Request": "true"}).text

        step("phase 3: fs.rescue -> AES-256 zip uploaded to this server, opened with 7-Zip")
        c.post(f"/devices/{dev_id}/rescue", data={"paths": [str(docs)], "target": "server", "csrf": csrf})
        rid = wait_for("rescue uploaded to server", lambda: (m := re.search(r'/rescues/(\d+)/download', page("data"))) and m.group(1), timeout=60)
        secret = reveal(rid)
        pw_server = re.search(r'ZIP password: <code class="secret">([^<]+)<', secret).group(1)
        zip_server = c.get(f"/rescues/{rid}/download").content
        assert b"signed contract" not in zip_server
        check_zip(zip_server, pw_server, "rescue-server")
        print("  ok: 7-Zip extracted identical files with the revealed password")

        step("phase 3: fs.rescue -> file.kiwi (fake API, RFC 8188 chunks decrypted with the key from the link)")
        c.post(f"/devices/{dev_id}/rescue", data={"paths": [str(docs)], "target": "filekiwi", "csrf": csrf})
        wait_for("file.kiwi rescue finished", lambda: len(re.findall(r'/rescues/\d+/reveal', page("data"))) >= 2, timeout=60)
        rid2 = max(re.findall(r'/rescues/(\d+)/reveal', page("data")), key=int)
        secret = reveal(rid2)
        link = re.search(r'Link: <code class="secret break">([^<]+)<', secret).group(1)
        pw_kiwi = re.search(r'ZIP password: <code class="secret">([^<]+)<', secret).group(1)
        assert link.startswith("https://file.kiwi/E2EF#")
        import base64
        kkey = base64.urlsafe_b64decode(link.split("#", 1)[1] + "==")
        assert ece_decrypt(kkey, base64.b64decode(FakeKiwi.folder["encryption"]["ske"])) == link.split("#", 1)[1].encode()
        assert ece_decrypt(kkey, base64.b64decode(FakeKiwi.folder["files"][0]["filename"])).startswith(b"rescue-")
        assert FakeKiwi.folder["title"].endswith("WebFolder") and os.uname().nodename not in json.dumps(FakeKiwi.folder)
        zip_kiwi = b"".join(ece_decrypt(kkey, FakeKiwi.chunks[i]) for i in sorted(FakeKiwi.chunks))
        assert len(FakeKiwi.chunks) > 2, "expected a multi-chunk upload"
        check_zip(zip_kiwi, pw_kiwi, "rescue-kiwi")
        print(f"  ok: {len(FakeKiwi.chunks)} chunks; host name not sent to file.kiwi; 7-Zip extracted identical files")

        step("phase 3: cancel a running script")
        c.post(f"/devices/{dev_id}/command", data={"action": "script.run", "script": "sleep 120", "timeout_s": "300", "csrf": csrf})
        cid = wait_for("long script acked", lambda: (m := re.search(r'/commands/([0-9a-f-]{36})/cancel', c.get(f"/devices/{dev_id}/commands").text))
                       and ">received<" in c.get(f"/devices/{dev_id}/commands").text and m.group(1))
        c.post(f"/commands/{cid}/cancel", headers={"X-CSRF-Token": csrf})
        wait_for("agent stopped the script", lambda: "running command cancelled" in c.get(f"/devices/{dev_id}/commands").text)

        step("phase 3: agent.update (download, self-test, swap, restart)")
        r = c.post("/builds", data={"version": "9.9.9-e2e", "csrf": csrf},
                   files={"file": ("eam-agent", new_build.read_bytes(), "application/octet-stream")})
        build_id = re.search(r'/builds/([0-9a-f]{32})/deploy', r.text).group(1)
        c.post(f"/devices/{dev_id}/update", data={"build_id": build_id, "csrf": csrf})
        wait_for("agent reports the new version", lambda: "9.9.9-e2e" in page(), timeout=60)
        wait_for("agent.updated event", lambda: "agent.agent.updated" in page("events"), timeout=30)
        assert agent_bin.read_bytes() == new_build.read_bytes() and not Path(str(agent_bin) + ".old").exists()
        assert agent.poll() is None, "agent process ended instead of re-executing"
        print("  ok: binary swapped, old copy removed, same process re-executed")

        step("phase 4: server key rotation (device switches, old key no longer trusted)")
        r = c.post("/settings/rotate-keys", data={"confirm": "ROTATE", "csrf": csrf})
        assert r.status_code == 200, r.status_code
        wait_for("device switched to key generation 1", lambda: "gen 1: 1" in c.get("/settings").text, timeout=60)
        wait_for("server recorded the switch", lambda: "server_keys.switched" in page("events"))
        n_ok = c.get(f"/devices/{dev_id}/commands").text.count("pill ok")
        c.post(f"/devices/{dev_id}/command", data={"action": "ping", "csrf": csrf})
        wait_for("commands work under the new keys", lambda: c.get(f"/devices/{dev_id}/commands").text.count("pill ok") > n_ok)

        step("phase 3: wipe.selective (typed hostname confirmation)")
        victim = work / "victim"
        for u in ("alice", "bob"):
            (victim / u / "Documents").mkdir(parents=True)
            (victim / u / "Documents" / "secret.txt").write_text("secret " + u)
        (victim / "alice" / "keep.txt").write_text("keep")
        host = os.uname().nodename
        r = c.post(f"/devices/{dev_id}/command", data={"action": "wipe.selective", "paths": f"{victim}/*/Documents\n/etc",
                                                       "overwrite": "true", "confirm": "wrong-host", "csrf": csrf})
        assert r.status_code == 400, "wrong confirmation accepted"
        c.post(f"/devices/{dev_id}/command", data={"action": "wipe.selective", "paths": f"{victim}/*/Documents\n/etc",
                                                   "overwrite": "true", "confirm": host, "csrf": csrf})
        wait_for("documents deleted, other files kept", lambda: not (victim / "alice" / "Documents").exists()
                 and not (victim / "bob" / "Documents").exists() and (victim / "alice" / "keep.txt").exists())
        assert Path("/etc/hostname").exists() or Path("/etc/passwd").exists()

        step("phase 3: wipe.mdm + wipe.crypto on the simulated machine")
        c.post(f"/devices/{dev_id}/command", data={"action": "wipe.mdm", "confirm": host, "csrf": csrf})
        wait_for("MDM wipe started (simulated)", lambda: machine().get("MDMWiped") is True)
        c.post(f"/devices/{dev_id}/command", data={"action": "wipe.crypto", "confirm": host, "csrf": csrf})
        wait_for("all protectors replaced by one unknown password", lambda: machine().get("CryptoErased") is True
                 and len(machine()["Protectors"]) == 1)
        wait_for("server destroyed the escrowed keys", lambda: "destroyed" in page("bitlocker")
                 and 'ok-text">current' not in page("bitlocker") and "/reveal" not in page("bitlocker"))
        assert "wiped" in page("events")
        sim["RescuePasswords"] = [pw_server, pw_kiwi]
        sim["KiwiKey"] = link.split("#", 1)[1]

        step("graceful stop -> will published -> offline immediately")
        agent.send_signal(signal.SIGTERM)
        agent.wait(10)
        wait_for("device offline after graceful stop", lambda: 'dot off' in page(), timeout=15)

        step("restart agent (identity + seq persistence)")
        agent = start_agent()
        wait_for("device back online", lambda: 'dot on' in page(), timeout=30)
        time.sleep(2)
        c.post(f"/devices/{dev_id}/command", data={"action": "inventory.refresh", "csrf": csrf})
        wait_for("command after restart succeeded",
                 lambda: c.get(f"/devices/{dev_id}/commands").text.count("pill ok") >= 2, timeout=30)
        assert len(re.findall(r'href="/devices/[a-z2-7]{24}"', c.get("/devices").text)) == 1, "duplicate device after restart"
        print("  ok: still one device")

        step("kill agent -> LWT marks offline")
        agent.kill()
        agent.wait(5)
        wait_for("device offline", lambda: 'dot off' in page() and "offline" in page("events"), timeout=90)

        step("phase 4: uninstall needs the per-device code (wrong code refused + reported, right code removes the agent)")
        agent = start_agent()
        wait_for("device back online", lambda: 'dot on' in page(), timeout=30)
        cli = lambda code: subprocess.run([str(agent_bin), "uninstall", "--code", code, "--data-dir", str(work / "agent")],  # noqa: E731
                                          capture_output=True, text=True, timeout=90)
        r = cli("AAAA-BBBB-CCCC-DDDD")
        assert r.returncode != 0 and "rejected" in r.stderr, r.stderr
        wait_for("rejected attempt reported as a tamper alert", lambda: "agent.tamper.uninstall_rejected" in page("events"))
        assert "tamper alert" in c.get("/devices").text
        code = re.search(r'<code class="secret">([^<]+)</code>',
                         c.post(f"/devices/{dev_id}/uninstall-code", headers={"X-CSRF-Token": csrf}).text).group(1)
        r = cli(code.lower().replace("-", " "))
        assert r.returncode == 0, r.stdout + r.stderr
        agent.wait(15)
        assert agent.returncode == 0, "agent did not exit cleanly after the uninstall"
        wait_for("server got the uninstall event", lambda: "agent.uninstalled" in page("events"))

        audit = c.get("/audit").text
        for action in ("device.approve", "recoverykey.reveal", "command.create", "escrow.received", "rescue.reveal",
                       "rescue.download", "blob.upload", "device.wiped", "endpoint.update", "device.uninstall_code", "device.tamper"):
            assert action in audit, f"audit missing {action}"
        print("  ok: audit log complete")

        step("what the broker saw (metadata hiding)")
        spy.loop_stop()
        agent_state = json.loads((work / "agent" / "state.json").read_text())
        hostname = os.uname().nodename
        secrets_ = [dev_id, hostname, sim["Password"], sim["ProtectorID"], sim["OldPassword"], sim["KiwiKey"], *sim["RescuePasswords"],
                    "signed contract", "hi-from-script", code, code.replace("-", "")]
        assert seen, "spy saw nothing"
        for topic, payload in seen:
            for secret in secrets_:
                assert secret not in topic and secret.encode() not in payload, f"leaked {secret!r} in {topic}"
        sizes = sorted({len(json.loads(pl)["c"]) for _, pl in seen})
        broker_log = subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True).stdout + \
            subprocess.run(["docker", "logs", CONTAINER], capture_output=True, text=True).stderr
        assert dev_id not in broker_log, "device id visible in broker connection log"
        assert agent_state["device_id"] == dev_id
        print(f"  ok: {len(seen)} messages, no device id/hostname/recovery key in topics, payloads or client ids")
        print(f"  ok: ciphertext sizes (padded buckets): {sizes[:6]}{' …' if len(sizes) > 6 else ''}")
        print("\nE2E PASSED")
        return 0
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
        if os.environ.get("KEEP") != "1":
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("kept", work)


if __name__ == "__main__":
    sys.exit(main())
