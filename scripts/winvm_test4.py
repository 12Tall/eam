"""Phase 4 test in the dedicated Windows VM: tamper protection, guard, update rollback, uninstall code,
Windows Location.

    uv run --project server python scripts/winvm.py test4          (make winvm-test4)

  A  install (tamper protection on by default) + enroll; Windows Location policy on
  B  as a local administrator: stop / reconfigure / delete the service, edit its registry key,
     delete the binary, overwrite the state, uninstall without a code -> all refused
  C  as SYSTEM (= an administrator who took ownership): disable + stop the service -> the guard
     repairs it and the console gets tamper alerts
  D  agent.update to a build that crashes at start -> the guard rolls back, the console is told
  E  agent.update to a good build -> the guard runs the new binary too
  F  uninstall with a wrong code (refused + alert), then with the device's code -> agent and guard
     gone, administrators can delete the files again

The VM is restored to the `clean` snapshot at the end (KEEP_VM=1 skips that)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

import winvm
from winvm_test2 import INSTALL_JOB, Fail, wait

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT, ENDPOINT_PORT = 18094, 18447
ADMIN_PW = "winvm-test4-admin-pw"
V1, V_CRASH, V2 = "0.4.0-vm", "0.4.0-vm+crashtest", "0.4.0-vm2"
EXE = r"C:\Program Files\WdgaEAM\eam-agent.exe"

ADMIN_TAMPER = r'''
$r = [ordered]@{}
$o = & sc.exe stop WdgaEAM 2>&1;                 $r.sc_stop = $LASTEXITCODE
$o = & sc.exe config WdgaEAM start= disabled 2>&1; $r.sc_config = $LASTEXITCODE
$o = & sc.exe delete WdgaEAM 2>&1;               $r.sc_delete = $LASTEXITCODE
$o = & sc.exe stop WdgaEAMGuard 2>&1;            $r.guard_stop = $LASTEXITCODE
try { Set-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\WdgaEAM -Name Start -Value 4 -ErrorAction Stop; $r.registry = 'written' } catch { $r.registry = 'denied' }
try { Remove-Item 'C:\Program Files\WdgaEAM\eam-agent.exe' -Force -ErrorAction Stop; $r.binary = 'deleted' } catch { $r.binary = 'denied' }
try { [IO.File]::WriteAllText('C:\ProgramData\WdgaEAM\state.bin', 'x'); $r.state = 'written' } catch { $r.state = 'denied' }
$out = & 'C:\Program Files\WdgaEAM\eam-agent.exe' uninstall 2>&1 | Out-String; $r.uninstall_exit = $LASTEXITCODE
$r.uninstall_msg = ($out -replace '\s+', ' ').Trim()
try { Stop-Process -Name eam-agent -Force -ErrorAction Stop; $r.kill = 'killed' } catch { $r.kill = 'denied' }
Start-Sleep 25
$r.agent = [string](Get-Service WdgaEAM).Status
$r.guard = [string](Get-Service WdgaEAMGuard).Status
$r.start_mode = [string](Get-CimInstance Win32_Service -Filter "Name='WdgaEAM'").StartMode
'RESULT=' + (ConvertTo-Json -Compress $r)
'''


def run_test4(vm: Path, broker_host_url: str, broker_guest_url: str, timeout: int) -> int:
    from winvm_test3 import lan_ip  # noqa: PLC0415
    run_id = "p4-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    work = vm / "tests" / run_id
    out = vm / "shared" / "results" / run_id
    for d in (work, out, work / "bin"):
        d.mkdir(parents=True, exist_ok=True)
    ip = lan_ip()
    benv = dict(os.environ, GOOS="windows", GOARCH="amd64")
    exes = {}
    for ver in (V1, V_CRASH, V2):
        exes[ver] = work / "bin" / f"eam-agent-{ver.replace('+', '_')}.exe"
        subprocess.run(["go", "build", "-trimpath", "-ldflags", f"-s -w -X main.Version={ver}", "-o", str(exes[ver]), "./cmd/eam-agent"],
                       cwd=ROOT / "agent", env=benv, check=True)
    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=broker_host_url,
               EAM_BROKER_CA=str(vm / "tls" / "ca.crt"), EAM_AGENT_BROKER_URL=broker_guest_url,
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT),
               EAM_ENDPOINT_BIND=ip, EAM_ENDPOINT_PORT=str(ENDPOINT_PORT), EAM_PUBLIC_IP_DETECT="0", EAM_UPNP="0")
    py = [sys.executable, "-m", "eam_server"]
    checks: dict[str, dict] = {}
    server: subprocess.Popen | None = None
    base = f"http://127.0.0.1:{HTTP_PORT}"

    def check(name, ok, detail=None, fatal=True):
        checks[name] = {"ok": bool(ok), "detail": detail}
        print(f"  {'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail not in (None, "") else ""))
        if not ok and fatal:
            raise Fail(name)

    def shot(name):
        try:
            winvm.screenshot(out / f"{name}.png")
        except Exception as e:  # noqa: BLE001
            print("  (screenshot failed:", e, ")")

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
        from eam_server.models import Command, Device, DeviceEvent  # noqa: PLC0415
        from sqlmodel import Session, col, select  # noqa: PLC0415
        settings = Settings()
        keys = load_keys(settings)
        engine = make_engine(settings.db_path, keys.db_key)
        with Session(engine) as s:
            svc.set_policy(s, {"heartbeat_s": 30, "inventory_s": 3600, "location_windows": True})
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

        def events(prefix=""):
            with Session(engine) as s:
                return [e.kind for e in s.exec(select(DeviceEvent).where(DeviceEvent.device_id == dev_id)).all() if e.kind.startswith(prefix)]

        def finished(cmd_id, wait_s, label):
            def done():
                with Session(engine) as s:
                    x = s.get(Command, cmd_id)
                    return x if x.status in ("succeeded", "failed", "expired", "cancelled") else None
            x = wait(f"{label} finished", done, timeout=wait_s, every=2)
            res = x.result_obj()
            print(f"     -> {x.status}: {res.get('output') or ''} {res.get('error') or ''}".rstrip()[:300])
            return x.status == "succeeded", res

        def newest(action):
            with Session(engine) as s:
                return s.exec(select(Command.id).where(Command.device_id == dev_id, Command.action == action)
                              .order_by(col(Command.created_at).desc())).first()

        def command(action, wait_s=300, **params):
            r = c.post(f"/devices/{dev_id}/command", data={"action": action, "csrf": csrf, **params})
            if r.status_code != 200:
                raise Fail(f"{action}: HTTP {r.status_code} {r.text[:200]}")
            return finished(newest(action), wait_s, action)

        def update_to(ver):
            r = c.post("/builds", data={"version": ver, "csrf": csrf},
                       files={"file": ("eam-agent.exe", exes[ver].read_bytes(), "application/octet-stream")})
            build_id = re.findall(r'/builds/([0-9a-f]{32})/deploy', r.text)[0]  # newest first
            c.post(f"/devices/{dev_id}/update", data={"build_id": build_id, "csrf": csrf})
            return finished(newest("agent.update"), 300, f"agent.update -> {ver}")

        # ------------------------------------------------------------------ A
        print("\n== A. install (tamper-protected) + enroll")
        payload = vm / "shared" / "eamtest" / run_id
        payload.mkdir(parents=True, exist_ok=True)
        subprocess.run(py + ["create-token", "--label", run_id, "--out", str(payload / "eam-agent.json")],
                       env=env, cwd=ROOT / "server", check=True, capture_output=True)
        check("agent config has tamper protection on", json.loads((payload / "eam-agent.json").read_text())["tamper_protection"] is True)
        shutil.copy2(exes[V1], payload / "eam-agent.exe")
        (vm / "shared" / "jobs" / f"{run_id}-install.ps1").write_text(
            "param([string]$Share, [string]$Out)\n" + INSTALL_JOB.replace("__ID__", run_id), encoding="utf-8")
        dev_id = wait("device enrolled", lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1),
                      timeout=300)
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        wait("inventory received", lambda: bool(device().inv()), timeout=240)
        inv = device().inv()
        loc_err = [e for e in inv.get("errors") or [] if e.startswith("windows location")]
        loc = inv.get("location") or {}
        check("Windows Location queried (fix, or the reason why not)", loc.get("source") == "windows" or loc_err,
              loc if loc.get("source") == "windows" else loc_err[:1])
        st = winvm.run_ps("(Get-Service WdgaEAM).Status; (Get-Service WdgaEAMGuard).Status; icacls 'C:\\Program Files\\WdgaEAM'")
        check("agent + guard services running", st.count("Running") >= 2, " ".join(st.split()[:2]))

        # ------------------------------------------------------------------ B
        print("\n== B. local administrator tries to get rid of the agent")
        res_b = winvm.run_ps(ADMIN_TAMPER, timeout=180)
        r = json.loads(res_b.split("RESULT=", 1)[1].strip().splitlines()[0])
        print("     ", r)
        check("sc stop / config / delete refused (access denied)", r["sc_stop"] == 5 and r["sc_config"] == 5 and r["sc_delete"] == 5,
              {k: r[k] for k in ("sc_stop", "sc_config", "sc_delete")})
        check("guard cannot be stopped either", r["guard_stop"] == 5, r["guard_stop"])
        check("service registry key read-only for admins", r["registry"] == "denied")
        check("agent binary cannot be deleted", r["binary"] == "denied")
        check("agent state cannot be overwritten", r["state"] == "denied")
        check("uninstall without the code refused", r["uninstall_exit"] != 0 and "tamper-protected" in r["uninstall_msg"], r["uninstall_msg"][:120])
        check("agent running again after the kill attempt", r["agent"] == "Running" and r["guard"] == "Running" and r["start_mode"] == "Auto",
              f"kill={r['kill']}, agent={r['agent']}, guard={r['guard']}, start={r['start_mode']}")
        wait("agent back online", lambda: device().online, timeout=180, every=3)

        # ------------------------------------------------------------------ C
        print("\n== C. tampering as SYSTEM (an administrator who took ownership)")
        ok, res = command("script.run", shell="cmd", timeout_s="60", script="sc.exe config WdgaEAM start= disabled")
        check("service disabled (as SYSTEM)", ok, (res.get("data") or {}).get("stdout", "")[:80])
        wait("guard reset the start type + alert reached the console", lambda: "agent.tamper.start_type" in events(), timeout=240, every=5)
        hello = device().last_hello_ts
        ok, res = command("script.run", shell="powershell", timeout_s="60",
                          script="Start-Process cmd.exe -ArgumentList '/c','ping -n 6 127.0.0.1 >nul & sc.exe stop WdgaEAM' -WindowStyle Hidden")
        check("delayed service stop scheduled (as SYSTEM)", ok)
        wait("agent stopped and was restarted by the guard (new hello)", lambda: device().online and device().last_hello_ts > hello,
             timeout=300, every=3)
        wait("alerts: service stopped + guard restarted it", lambda: {"agent.tamper.service_stopped", "agent.tamper.restarted"} <= set(events()),
             timeout=240, every=5)
        mode = winvm.run_ps("(Get-CimInstance Win32_Service -Filter \"Name='WdgaEAM'\").StartMode")
        check("start type back to automatic", "Auto" in mode, mode.strip())
        page = c.get("/devices").text
        check("console flags the device", "tamper alert" in page)

        # ------------------------------------------------------------------ D
        print("\n== D. update to a build that crashes at start -> guard rolls back")
        hello = device().last_hello_ts
        ok, res = update_to(V_CRASH)
        check("crashing build passed the self-test and was installed", ok, res.get("output") or res.get("error"))
        wait("guard rolled back (agent back on the old version)", lambda: device().online and device().last_hello_ts > hello
             and device().agent_version == V1, timeout=600, every=5)
        wait("console told: rollback + update failed", lambda: {"agent.update.rollback", "agent.agent.update_failed"} <= set(events()),
             timeout=240, every=5)
        st = winvm.run_ps(f"'bad=' + (Test-Path '{EXE}.bad'); 'pending=' + (Test-Path 'C:\\ProgramData\\WdgaEAM\\update.pending'); & '{EXE}' version")
        check("broken binary set aside, old one running", "bad=True" in st and "pending=False" in st and V1 in st, " ".join(st.split()))
        shot("D-after-rollback")

        # ------------------------------------------------------------------ E
        print("\n== E. good update -> guard refreshed")
        hello = device().last_hello_ts
        ok, res = update_to(V2)
        check("good update installed", ok, res.get("output") or res.get("error"))
        wait("agent runs the new version", lambda: device().agent_version == V2 and device().last_hello_ts > hello, timeout=300, every=3)
        wait("agent.updated event", lambda: "agent.agent.updated" in events(), timeout=120, every=3)
        time.sleep(15)
        st = winvm.run_ps(rf"""$a = (Get-FileHash '{EXE}').Hash; $g = (Get-FileHash 'C:\Program Files\WdgaEAM\eam-guard.exe').Hash
'same=' + ($a -eq $g); 'old=' + (Test-Path '{EXE}.old'); 'guard=' + (Get-Service WdgaEAMGuard).Status""")
        check("guard binary = new agent binary, old file removed", "same=True" in st and "old=False" in st and "guard=Running" in st,
              " ".join(st.split()))

        # ------------------------------------------------------------------ F
        print("\n== F. uninstall with the device's code")
        st = winvm.run_ps(f"& '{EXE}' uninstall --code AAAA-BBBB-CCCC-DDDD 2>&1 | Out-String; 'exit=' + $LASTEXITCODE", timeout=200)
        check("wrong code refused", "exit=1" in st and "rejected" in st, " ".join(st.split())[-120:])
        wait("wrong code reported", lambda: "agent.tamper.uninstall_rejected" in events(), timeout=180, every=5)
        code = svc.uninstall_code(keys.kek, dev_id)
        st = winvm.run_ps(rf"""& '{EXE}' uninstall --code {code.lower()} 2>&1 | Out-String; 'exit=' + $LASTEXITCODE
'agent=' + [string](Get-Service WdgaEAM -ErrorAction SilentlyContinue).Status
'guard=' + [string](Get-Service WdgaEAMGuard -ErrorAction SilentlyContinue).Status
Start-Sleep 3
try {{ Remove-Item 'C:\Program Files\WdgaEAM' -Recurse -Force -ErrorAction Stop; 'files=removed' }} catch {{ 'files=' + $_.Exception.Message }}""", timeout=240)
        gone = re.search(r"^agent=\s*$", st, re.M) and re.search(r"^guard=\s*$", st, re.M)
        check("uninstalled with the code: both services gone", "exit=0" in st and gone, " ".join(st.split())[-160:])
        check("administrators can delete the files again", "files=removed" in st, None)
        wait("console got the uninstall event", lambda: "agent.uninstalled" in events(), timeout=120, every=3)

        failed = [k for k, v in checks.items() if not v["ok"]]
        print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
        return 1 if failed else 0
    except Fail as e:
        print("FAILED:", e)
        shot("failure")
        return 1
    finally:
        if server:
            server.terminate()
            server.wait(10)
        (out / "report.json").write_text(json.dumps({"run_id": run_id, "checks": checks}, indent=2, default=str))
        print("report:", out / "report.json")
        if os.environ.get("KEEP_VM") != "1":
            print("== restoring snapshot 'clean'")
            winvm.snapshot("clean", restore=True)
