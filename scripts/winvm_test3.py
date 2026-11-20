"""Phase 3 test in the dedicated Windows VM: data transfer and erase, driven through the real server.

    uv run --project server python scripts/winvm.py test3          (make winvm-test3)

The guest reaches the server's public file endpoint on this host's LAN address (as an agent would
reach the office router), and a fake file.kiwi API on the same address. Parts:

  A  install + enroll; the agent learns the endpoint from the signed heartbeat
  B  file.push (SHA-256 checked in the guest, non-ASCII path)
  C  script.run: PowerShell + cmd as SYSTEM, UTF-8 output, exit code, timeout kills the process tree
  D  fs.list: drives, C:\\Users, hidden/system flags
  E  fs.rescue -> server: AES-256 zip opened with 7-Zip, a locked file is skipped and reported
  F  fs.rescue -> (fake) file.kiwi: chunks decrypted with the key from the link, opened with 7-Zip
  G  cancel a running script
  H  agent.update: download, self-test, swap, restart by the service manager, old file removed
  I  wipe.selective: typed confirmation, system paths refused, read-only files deleted
  J  wipe.mdm: Windows factory reset starts                                   -> restore snapshot
  K  wipe.crypto on an encrypted C:, then the *old escrowed* key no longer opens the disk -> restore

The VM is restored to the `clean` snapshot at the end (KEEP_VM=1 skips that)."""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

import winvm
from e2e import FakeKiwi, ece_decrypt, seven_zip_extract
from winvm_test2 import CLEANUP_JOB, INSTALL_JOB, Fail, wait

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT, ENDPOINT_PORT = 18092, 18444
ADMIN_PW = "winvm-test3-admin-pw"
NEW_VERSION = "0.3.0-vm-update"

RESCUE_SETUP = r'''
$d = 'C:\Users\Public\Documents\EAMRescue'
Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force "$d\sub" | Out-Null
Set-Content -Path "$d\report.txt" -Value 'quarterly numbers' -Encoding UTF8
Set-Content -Path "$d\sub\中文报告.txt" -Value '中文内容' -Encoding UTF8
$b = New-Object byte[] (3MB); (New-Object Random 42).NextBytes($b); [IO.File]::WriteAllBytes("$d\big.bin", $b)
Set-Content -Path "$d\locked.txt" -Value 'in use' -Encoding UTF8
# hold locked.txt open without sharing, like an open Outlook PST
Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',"`$f=[IO.File]::Open('$d\locked.txt','Open','ReadWrite','None'); Start-Sleep 900"
# wait until the lock is really held (a cold VM needs several seconds to start PowerShell)
$locked = $false
for ($i = 0; $i -lt 60 -and -not $locked; $i++) {
  try { $t = [IO.File]::Open("$d\locked.txt", 'Open', 'Read', 'ReadWrite'); $t.Close(); Start-Sleep 1 } catch { $locked = $true }
}
'LOCKED=' + $locked
$h = @{}
Get-ChildItem $d -Recurse -File | Where-Object Name -ne 'locked.txt' | ForEach-Object { $h[$_.FullName.Substring($d.Length + 1).Replace('\','/')] = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower() }
# the runner's log goes through the OEM code page: send the (non-ASCII) JSON as base64 in short lines
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress $h)))
'HASHES-BEGIN'; for ($i = 0; $i -lt $b64.Length; $i += 64) { $b64.Substring($i, [Math]::Min(64, $b64.Length - $i)) }; 'HASHES-END'
'''

VICTIM_SETUP = r'''
$v = 'C:\EAMTest\victim'
Remove-Item $v -Recurse -Force -ErrorAction SilentlyContinue
foreach ($u in 'u1','u2') { New-Item -ItemType Directory -Force "$v\$u\Documents\deep" | Out-Null; Set-Content "$v\$u\Documents\deep\secret.txt" "secret $u" }
Set-ItemProperty "$v\u1\Documents\deep\secret.txt" -Name IsReadOnly -Value $true
Set-Content "$v\u1\keep.txt" 'keep'
'ok'
'''


def lan_ip() -> str:
    """The host address other machines (and the VM, via slirp) use to reach this host."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # no packet is sent for UDP connect
        return s.getsockname()[0]
    finally:
        s.close()


def build_agents(dest: Path) -> tuple[Path, Path]:
    dest.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, GOOS="windows", GOARCH="amd64")
    first, second = dest / "eam-agent.exe", dest / "eam-agent-new.exe"
    for out, ver in ((first, "0.3.0-vm"), (second, NEW_VERSION)):
        subprocess.run(["go", "build", "-trimpath", "-ldflags", f"-s -w -X main.Version={ver}", "-o", str(out), "./cmd/eam-agent"],
                       cwd=ROOT / "agent", env=env, check=True)
    return first, second


def run_test3(vm: Path, broker_host_url: str, broker_guest_url: str, timeout: int) -> int:
    run_id = "p3-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    work = vm / "tests" / run_id
    out = vm / "shared" / "results" / run_id
    for d in (work, out):
        d.mkdir(parents=True, exist_ok=True)
    ip = lan_ip()
    exe, exe_new = build_agents(work / "bin")
    kiwi = http.server.ThreadingHTTPServer((ip, 0), FakeKiwi)
    threading.Thread(target=kiwi.serve_forever, daemon=True).start()
    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=broker_host_url,
               EAM_BROKER_CA=str(vm / "tls" / "ca.crt"), EAM_AGENT_BROKER_URL=broker_guest_url,
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT),
               EAM_ENDPOINT_BIND=ip, EAM_ENDPOINT_PORT=str(ENDPOINT_PORT), EAM_PUBLIC_IP_DETECT="0", EAM_UPNP="0",
               EAM_FILEKIWI_API=f"http://{ip}:{kiwi.server_port}")
    py = [sys.executable, "-m", "eam_server"]
    checks: dict[str, dict] = {}
    server: subprocess.Popen | None = None
    base = f"http://127.0.0.1:{HTTP_PORT}"
    print(f"run {run_id}: endpoint https://{ip}:{ENDPOINT_PORT}, fake file.kiwi http://{ip}:{kiwi.server_port}")

    def check(name, ok, detail=None, fatal=True):
        checks[name] = {"ok": bool(ok), "detail": detail}
        print(f"  {'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail not in (None, "") else ""))
        if not ok and fatal:
            raise Fail(name)

    def skip(name, why):
        checks[name] = {"ok": True, "skipped": why}
        print(f"  SKIP: {name} — {why}")

    def shot(name):
        try:
            winvm.screenshot(out / f"{name}.png")
        except Exception as e:  # noqa: BLE001
            print("  (screenshot failed:", e, ")")

    def stop_server():
        nonlocal server
        if server:
            server.terminate()
            server.wait(10)
            server = None

    try:
        if not winvm._running():
            winvm.up()
        wait("guest runner alive", lambda: winvm.runner_alive(30), timeout=timeout, every=5)

        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True, capture_output=True)
        sys.path.insert(0, str(ROOT / "server"))
        os.environ["EAM_DATA_DIR"] = env["EAM_DATA_DIR"]
        from eam_server import endpoint as ep  # noqa: PLC0415
        from eam_server import services as svc  # noqa: PLC0415
        from eam_server.config import Settings, load_keys  # noqa: PLC0415
        from eam_server.db import make_engine  # noqa: PLC0415
        from eam_server.models import Command, Device, DeviceEvent, RecoveryKey, Rescue  # noqa: PLC0415
        from sqlmodel import Session, col, select  # noqa: PLC0415
        settings = Settings()
        keys = load_keys(settings)
        engine = make_engine(settings.db_path, keys.db_key)
        with Session(engine) as s:
            svc.set_policy(s, {"heartbeat_s": 30, "inventory_s": 3600})
            ep.set_config(s, {"enabled": True, "host": ip, "port": ENDPOINT_PORT})
            s.commit()
        log = open(work / "server.log", "a")
        server = subprocess.Popen(py + ["serve"], env=env, cwd=ROOT / "server", stdout=log, stderr=log)
        wait("server up + broker connected", lambda: httpx.get(base + "/healthz").json()["mqtt"], timeout=60, every=1)
        c = httpx.Client(base_url=base, follow_redirects=True, timeout=60)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf": csrf}).text).group(1)
        dev_id = ""

        def device() -> Device:
            with Session(engine) as s:
                return s.get(Device, dev_id)

        def newest(action):
            with Session(engine) as s:
                return s.exec(select(Command.id).where(Command.device_id == dev_id, Command.action == action)
                              .order_by(col(Command.created_at).desc())).first()

        def finished(cmd_id, timeout_s, label):
            def done():
                with Session(engine) as s:
                    x = s.get(Command, cmd_id)
                    return x if x.status in ("succeeded", "failed", "expired", "cancelled") else None
            x = wait(f"{label} finished", done, timeout=timeout_s, every=2)
            res = x.result_obj()
            print(f"     -> {x.status}: {res.get('output') or ''} {res.get('error') or ''}".rstrip()[:300])
            return x.status == "succeeded", res

        def command(action, dry=False, wait_s=300, **params):
            r = c.post(f"/devices/{dev_id}/command", data={"action": action, "csrf": csrf, **({"dry_run": "true"} if dry else {}), **params})
            if r.status_code != 200:
                raise Fail(f"{action}: HTTP {r.status_code} {r.text[:200]}")
            return finished(newest(action), wait_s, action + (" (dry-run)" if dry else ""))

        def install(tag):
            payload = vm / "shared" / "eamtest" / f"{run_id}-{tag}"
            payload.mkdir(parents=True, exist_ok=True)
            subprocess.run(py + ["create-token", "--label", f"{run_id}-{tag}", "--out", str(payload / "eam-agent.json")],
                           env=env, cwd=ROOT / "server", check=True, capture_output=True)
            shutil.copy2(exe, payload / "eam-agent.exe")
            # uninstall a previous agent first (a test run that was interrupted leaves one behind)
            (vm / "shared" / "jobs" / f"{run_id}-{tag}-install.ps1").write_text(
                "param([string]$Share, [string]$Out)\n" + CLEANUP_JOB + "Start-Sleep 3\n" + INSTALL_JOB.replace("__ID__", f"{run_id}-{tag}"), encoding="utf-8")
            known = set(re.findall(r'href="/devices/([a-z2-7]{24})"', c.get("/devices?status=").text))
            new = wait("device enrolled", lambda: next((d for d in re.findall(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)
                                                         if d not in known), None), timeout=300)
            c.post(f"/devices/{new}/approve", data={"csrf": csrf})
            return new

        # ------------------------------------------------------------------ A
        print("\n== A. install + enroll; endpoint delivered in the signed heartbeat")
        dev_id = install("a")
        wait("inventory received", lambda: bool(device().inv()), timeout=240)
        host = device().hostname
        caps = device().caps()
        print(f"     host {host}, caps {caps}")
        ok, res = command("ping")
        check("agent version reported", device().agent_version == "0.3.0-vm", device().agent_version)

        # ------------------------------------------------------------------ B
        print("\n== B. file.push")
        payload_bytes = os.urandom(2 << 20) + "推送测试\n".encode() * 100
        dest = "C:\\EAMTest\\推送\\payload.bin"
        r = c.post(f"/devices/{dev_id}/push", data={"dest": dest, "dry_run": "true", "csrf": csrf},
                   files={"file": ("payload.bin", payload_bytes, "application/octet-stream")})
        ok, res = finished(newest("file.push"), 120, "file.push (dry-run)")
        check("push dry-run: endpoint reachable from the guest (pinned TLS)", ok and res.get("dry_run"), res.get("output") or res.get("error"))
        c.post(f"/devices/{dev_id}/push", data={"dest": dest, "csrf": csrf}, files={"file": ("payload.bin", payload_bytes, "application/octet-stream")})
        ok, res = finished(newest("file.push"), 300, "file.push")
        check("file.push", ok, res.get("output") or res.get("error"))
        got = winvm.run_ps(f"(Get-FileHash -Algorithm SHA256 '{dest}').Hash.ToLower()")
        check("pushed file hash verified in the guest", hashlib.sha256(payload_bytes).hexdigest() in got, got.strip()[-64:])

        # ------------------------------------------------------------------ C
        print("\n== C. script.run as SYSTEM")
        ok, res = command("script.run", shell="powershell", timeout_s="60",
                          script="whoami\n'中文输出 ✓'\n$PSVersionTable.PSVersion.Major\nWrite-Error 'to stderr'\nexit 7")
        d = res.get("data") or {}
        check("PowerShell runs as SYSTEM", "nt authority\\system" in d.get("stdout", "").lower(), d.get("stdout", "")[:80])
        check("UTF-8 output captured", "中文输出 ✓" in d.get("stdout", ""), None)
        check("exit code + stderr reported", d.get("exit_code") == 7 and "to stderr" in d.get("stderr", "") and not ok, d.get("exit_code"))
        ok, res = command("script.run", shell="cmd", timeout_s="60", script="whoami\r\necho 中文 cmd\r\nver")
        d = res.get("data") or {}
        check("cmd script as SYSTEM", ok and "system" in d.get("stdout", "").lower(), d.get("stdout", "")[:120])
        check("cmd script UTF-8 output (chcp 65001)", "中文 cmd" in d.get("stdout", ""), d.get("stdout", "")[:120], fatal=False)
        ok, res = command("script.run", shell="powershell", timeout_s="15", wait_s=120,
                          script="Start-Process ping.exe -ArgumentList '-n','900','127.0.0.1' -WindowStyle Hidden\nStart-Sleep 900")
        check("timeout reported", not ok and "timed out" in (res.get("error") or ""), res.get("error"))
        left = winvm.run_ps("@(Get-Process ping -ErrorAction SilentlyContinue).Count")
        check("timeout killed the whole process tree (child ping.exe gone)", left.strip().splitlines()[-1].strip() == "0", left.strip())

        # ------------------------------------------------------------------ D
        print("\n== D. fs.list")
        def listing(path):
            frag = c.post(f"/devices/{dev_id}/fs", data={"path": path}, headers={"X-CSRF-Token": csrf}).text
            cid = re.search(r'/fs/([0-9a-f-]{36})"', frag).group(1)
            ok, res = finished(cid, 60, f"fs.list {path or '(drives)'}")
            return res.get("data") or {}
        roots = [e["path"] for e in listing("").get("entries", [])]
        check("drives listed", "C:\\" in roots, roots)
        users = {e["name"]: e for e in listing("C:\\Users").get("entries", [])}
        check("C:\\Users listed", "Public" in users and any(n.lower().startswith("eamtest") for n in users), sorted(users))
        rootl = listing("C:\\").get("entries", [])
        check("hidden/system attributes", any(e.get("system") and e.get("hidden") for e in rootl), [e["name"] for e in rootl if e.get("system")],
              fatal=False)

        # ------------------------------------------------------------------ E
        print("\n== E. fs.rescue -> server")
        setup = winvm.run_ps(RESCUE_SETUP)
        check("test file is locked by another process", "LOCKED=True" in setup, None)
        b64 = "".join(setup.split("HASHES-BEGIN", 1)[1].split("HASHES-END", 1)[0].split())
        hashes = json.loads(base64.b64decode(b64).decode("utf-8"))
        print(f"     guest files: {sorted(hashes)}")
        rescue_dir = "C:\\Users\\Public\\Documents\\EAMRescue"

        def verify_zip(zip_bytes: bytes, password: str, sub: str, skipped_expected: bool, res: dict):
            seven_zip_extract(zip_bytes, password, work / sub)
            root = work / sub / "x" / "C" / "Users" / "Public" / "Documents" / "EAMRescue"
            got = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
            check(f"{sub}: 7-Zip extracted identical files (incl. non-ASCII name)", got == hashes, sorted(got))
            report = (work / sub / "x" / "_rescue_report.txt").read_text(encoding="utf-8", errors="replace")
            if skipped_expected:
                check(f"{sub}: locked file skipped and reported", "locked.txt" in report and (res.get("data") or {}).get("skipped_count", 0) >= 1,
                      [x for x in report.splitlines() if "locked" in x])

        c.post(f"/devices/{dev_id}/rescue", data={"paths": [rescue_dir], "target": "server", "csrf": csrf})
        ok, res = finished(newest("fs.rescue"), 600, "fs.rescue (server)")
        check("rescue to server", ok, res.get("output") or res.get("error"))
        with Session(engine) as s:
            rs = s.exec(select(Rescue).where(Rescue.device_id == dev_id).order_by(col(Rescue.id).desc())).first()
        secret = svc.open_rescue_secret(keys.kek, rs)
        zip_server = c.get(f"/rescues/{rs.id}/download").content
        verify_zip(zip_server, secret["password"], "rescue-server", True, res)

        # ------------------------------------------------------------------ F
        print("\n== F. fs.rescue -> file.kiwi (fake API on the LAN)")
        c.post(f"/devices/{dev_id}/rescue", data={"paths": [rescue_dir], "target": "filekiwi", "csrf": csrf})
        ok, res = finished(newest("fs.rescue"), 600, "fs.rescue (file.kiwi)")
        check("rescue to file.kiwi", ok, res.get("output") or res.get("error"))
        with Session(engine) as s:
            rs = s.exec(select(Rescue).where(Rescue.device_id == dev_id).order_by(col(Rescue.id).desc())).first()
        secret = svc.open_rescue_secret(keys.kek, rs)
        key = base64.urlsafe_b64decode(secret["link"].split("#", 1)[1] + "==")
        zip_kiwi = b"".join(ece_decrypt(key, FakeKiwi.chunks[i]) for i in sorted(FakeKiwi.chunks))
        check("file.kiwi request carries no host name", host.lower() not in json.dumps(FakeKiwi.folder).lower(), FakeKiwi.folder.get("title"))
        verify_zip(zip_kiwi, secret["password"], "rescue-kiwi", False, res)
        winvm.run_ps("Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object CommandLine -like '*locked.txt*' | "
                     "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }; 'ok'")

        # ------------------------------------------------------------------ G
        print("\n== G. cancel a running script")
        c.post(f"/devices/{dev_id}/command", data={"action": "script.run", "script": "Start-Sleep 600", "timeout_s": "900", "csrf": csrf})
        sid = newest("script.run")
        def status_of(cmd_id):
            with Session(engine) as s:
                return s.get(Command, cmd_id).status
        wait("script received by the agent", lambda: status_of(sid) == "acked", timeout=60, every=1)
        time.sleep(3)
        c.post(f"/commands/{sid}/cancel", headers={"X-CSRF-Token": csrf})
        ok, res = finished(newest("cancel"), 60, "cancel")
        check("running script cancelled on the device", ok and "running command cancelled" in (res.get("output") or ""), res.get("output"))

        # ------------------------------------------------------------------ H
        print("\n== H. agent.update (restart by the Windows service manager)")
        r = c.post("/builds", data={"version": NEW_VERSION, "csrf": csrf},
                   files={"file": ("eam-agent.exe", exe_new.read_bytes(), "application/octet-stream")})
        build_id = re.search(r'/builds/([0-9a-f]{32})/deploy', r.text).group(1)
        hello = device().last_hello_ts
        c.post(f"/devices/{dev_id}/update", data={"build_id": build_id, "csrf": csrf})
        ok, res = finished(newest("agent.update"), 300, "agent.update")
        check("agent.update", ok, res.get("output") or res.get("error"))
        wait("service restarted with the new version", lambda: device().agent_version == NEW_VERSION and device().last_hello_ts > hello,
             timeout=300, every=3)
        def updated_event():
            with Session(engine) as s:
                return s.exec(select(DeviceEvent).where(DeviceEvent.device_id == dev_id, DeviceEvent.kind == "agent.agent.updated")).first()
        wait("agent.updated event", updated_event, timeout=60)
        st = winvm.run_ps(r"""$e='C:\Program Files\WdgaEAM\eam-agent.exe'
"old=" + (Test-Path "$e.old"); "new=" + (Test-Path "$e.new"); "svc=" + (Get-Service WdgaEAM).Status; & $e version""")
        check("old executable removed, service running the new file", "old=False" in st and "new=False" in st and "svc=Running" in st
              and NEW_VERSION in st, st.strip().replace("\n", " | "))

        # ------------------------------------------------------------------ I
        print("\n== I. wipe.selective")
        winvm.run_ps(VICTIM_SETUP)
        paths = "C:\\EAMTest\\victim\\*\\Documents\nC:\\Windows\nC:\\Users"
        r = c.post(f"/devices/{dev_id}/command", data={"action": "wipe.selective", "paths": paths, "confirm": "not-the-host", "csrf": csrf})
        check("wrong confirmation refused by the server", r.status_code == 400)
        ok, res = command("wipe.selective", dry=True, paths=paths)
        plan = {p["path"]: p for p in (res.get("data") or {}).get("plan", [])}
        check("dry-run: system paths refused", plan.get("C:\\Windows", {}).get("refused") and plan.get("C:\\Users", {}).get("refused"),
              {k: v.get("refused") for k, v in plan.items()})
        ok, res = command("wipe.selective", paths=paths, overwrite="true", confirm=host)
        st = winvm.run_ps(r"""'u1=' + (Test-Path 'C:\EAMTest\victim\u1\Documents'); 'u2=' + (Test-Path 'C:\EAMTest\victim\u2\Documents');
'keep=' + (Test-Path 'C:\EAMTest\victim\u1\keep.txt'); 'win=' + (Test-Path 'C:\Windows\System32\kernel32.dll')""")
        check("documents (incl. read-only file) deleted, rest untouched", ok and "u1=False" in st and "u2=False" in st and "keep=True" in st
              and "win=True" in st, st.strip().replace("\n", " "))

        # ------------------------------------------------------------------ J
        print("\n== J. wipe.mdm (factory reset)")
        if not caps.get("mdm_wipe"):
            skip("wipe.mdm", "MDM_RemoteWipe not reported by this Windows edition")
        else:
            try:
                ok, res = command("wipe.mdm", dry=True)
                check("wipe.mdm dry-run", ok, res.get("output") or res.get("error"), fatal=False)
                ok, res = command("wipe.mdm", confirm=host, wait_s=180)
                check("wipe.mdm started", ok, res.get("output") or res.get("error"), fatal=False)
                wait("device went offline (rebooting into reset)", lambda: not device().online, timeout=600, every=5)
                time.sleep(90)
                shot("J-mdm-reset")
                check("agent did not come back (Windows is resetting)", not device().online, None, fatal=False)
            except Fail as e:
                check("wipe.mdm", False, str(e), fatal=False)
                shot("J-mdm-failure")
        print("== restoring snapshot 'clean' before the crypto-erase test")
        winvm.snapshot("clean", restore=True)
        wait("guest runner alive after restore", lambda: winvm.runner_alive(30), timeout=900, every=5)

        # ------------------------------------------------------------------ K
        print("\n== K. wipe.crypto: escrowed keys stop working")
        dev_id = install("k")
        wait("inventory received", lambda: bool(device().inv()), timeout=240)
        ok, res = command("bitlocker.enable", used_space_only="true", method="XtsAes256", wait_s=400)
        check("bitlocker.enable", ok, res.get("output") or res.get("error"))

        def vol():
            return next((v for v in device().inv().get("bitlocker") or [] if v.get("mount") == "C:"), {})

        def encrypted():
            command("inventory.refresh", wait_s=120)
            time.sleep(4)
            return vol().get("volume_status") == "FullyEncrypted" and vol().get("protection_status") == "On"
        wait("C: FullyEncrypted", encrypted, timeout=1500, every=10)
        with Session(engine) as s:
            current = [k for k in s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev_id)).all() if not k.superseded_at]
        old_secret = svc.open_secret(keys.kek, current[-1])
        host = device().hostname
        ok, res = command("wipe.crypto", dry=True)
        check("wipe.crypto dry-run", ok and "C:" in str((res.get("data") or {}).get("volumes")), res.get("output") or res.get("error"))
        t_wipe = datetime.now(UTC)
        hello = device().last_hello_ts
        ok, res = command("wipe.crypto", confirm=host, wait_s=300)
        check("wipe.crypto", ok and (res.get("data") or {}).get("erased") == ["C:"], res.get("output") or res.get("error"))
        with Session(engine) as s:
            rks = s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev_id)).all()
            newer = [k for k in rks if k.created_at.replace(tzinfo=UTC) > t_wipe]
        check("server destroyed its escrowed keys", rks and all(k.destroyed_at and not k.ciphertext for k in rks), len(rks))
        check("no new recovery password was escrowed after the wipe", not newer, len(newer))
        time.sleep(45)  # 10 s reboot delay + firmware + boot manager -> recovery screen
        if not winvm._running():  # the recovery screen powers off after ~1 min idle
            winvm.compose("start", "windows")
            time.sleep(40)
        shot("K-recovery-screen")
        winvm.monitor(*[f"sendkey {d}" for d in old_secret.replace("-", "")], "sendkey ret")
        print("     typed the OLD escrowed recovery password")
        time.sleep(8)
        shot("K-after-old-key")
        wait("device offline", lambda: not device().online, timeout=300, every=5)
        time.sleep(120)
        check("the old escrowed key no longer unlocks the disk (no hello since the wipe)",
              not device().online and device().last_hello_ts == hello, None)

        failed = [k for k, v in checks.items() if not v["ok"]]
        print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
        return 1 if failed else 0
    except Fail as e:
        print("FAILED:", e)
        shot("failure")
        return 1
    finally:
        stop_server()
        kiwi.shutdown()
        (out / "report.json").write_text(json.dumps({"run_id": run_id, "checks": checks}, indent=2, default=str))
        print("report:", out / "report.json")
        if os.environ.get("KEEP_VM") != "1":
            print("== restoring snapshot 'clean'")
            winvm.snapshot("clean", restore=True)
