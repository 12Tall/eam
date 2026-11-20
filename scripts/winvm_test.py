"""Agent test inside the dedicated Windows VM (called by `winvm.py test`).

Host: real eam-server (encrypted DB) + TLS broker container. Guest: real eam-agent.exe installed
as a Windows service by a job file picked up by the VM's runner (deploy/winvm/oem/runner.ps1).

Checks: install + service config, enrollment over TLS, real WMI/registry inventory, BitLocker
escrow (if the VM has it), commands, crash -> SCM restart, DPAPI-protected state + ACL,
uninstall + cleanup. Report: .vm/shared/results/<id>/report.json"""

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

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT = 18090
ADMIN_PW = "winvm-test-admin-pw"

GUEST_JOB = r'''
param([string]$Share, [string]$Out)
$ErrorActionPreference = 'Continue'
$Id   = '__ID__'
$Src  = "$Share\eamtest\$Id"
$Work = "C:\EAMTest\run-$Id"
$Exe  = "$Work\eam-agent.exe"
function Save($Name, $Obj) { $Obj | ConvertTo-Json -Depth 6 | Set-Content "$Out\$Name" -Encoding utf8 }
function Step($Msg) { Add-Content "$Out\steps.log" ("{0:o} {1}" -f (Get-Date).ToUniversalTime(), $Msg) }

New-Item -ItemType Directory -Force $Work | Out-Null
Copy-Item "$Src\eam-agent.exe", "$Src\eam-agent.json" $Work -Force
$os = Get-CimInstance Win32_OperatingSystem
$mp = $null; try { $mp = Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion } catch {}
Save 'windows.json' @{ caption = $os.Caption; version = $os.Version; build = $os.BuildNumber; edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID; defender = $mp
  tpm = (Get-CimInstance -Namespace root\cimv2\security\microsofttpm Win32_Tpm -ErrorAction SilentlyContinue | Select-Object IsEnabled_InitialValue, SpecVersion) }

Step 'version'
$r = @{}
$r.version = (& $Exe version 2>&1 | Out-String).Trim()
Step 'install'
$r.install_output = (& $Exe install --config "$Work\eam-agent.json" 2>&1 | Out-String).Trim()
$r.install_exit = $LASTEXITCODE
$r.sc_qc = (& sc.exe qc WdgaEAM 2>&1 | Out-String)
$r.sc_qfailure = (& sc.exe qfailure WdgaEAM 2>&1 | Out-String)
$r.service_after_install = [string](Get-Service WdgaEAM -ErrorAction SilentlyContinue).Status

Step 'waiting for host (approval, commands)'
$deadline = (Get-Date).AddMinutes(15)
while (-not (Test-Path "$Src\host-done.flag") -and (Get-Date) -lt $deadline) {
  (& $Exe status 2>&1 | Out-String) | Set-Content "$Out\status-live.txt" -Encoding utf8
  Start-Sleep -Seconds 3
}
$r.status_before_crash = (& $Exe status 2>&1 | Out-String).Trim()

Step 'crash test'
$svc = Get-CimInstance Win32_Service -Filter "Name='WdgaEAM'"
$r.pid_before = $svc.ProcessId
Stop-Process -Id $svc.ProcessId -Force -ErrorAction SilentlyContinue
$restarted = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 2
  $s2 = Get-CimInstance Win32_Service -Filter "Name='WdgaEAM'"
  if ($s2.State -eq 'Running' -and $s2.ProcessId -ne $r.pid_before -and $s2.ProcessId -ne 0) { $restarted = $true; $r.pid_after = $s2.ProcessId; break }
}
$r.restarted_after_crash = $restarted
Start-Sleep -Seconds 8   # let it reconnect (host verifies it comes back online)
Set-Content "$Out\crash-done.flag" 'ok'
$deadline = (Get-Date).AddMinutes(3)
while (-not (Test-Path "$Src\host-done2.flag") -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }

Step 'state protection'
$state = 'C:\ProgramData\WdgaEAM\state.bin'
$bytes = [IO.File]::ReadAllBytes($state)
$text = [Text.Encoding]::ASCII.GetString($bytes)
$r.state_size = $bytes.Length
$r.state_plaintext_visible = ($text -match 'sign_seed|device_id|box_priv')
$r.acl_programdata = (& icacls 'C:\ProgramData\WdgaEAM' 2>&1 | Out-String)
Copy-Item 'C:\ProgramData\WdgaEAM\agent.log*' $Out -ErrorAction SilentlyContinue

Step 'uninstall'
$r.uninstall_output = (& $Exe uninstall 2>&1 | Out-String).Trim()
$r.uninstall_exit = $LASTEXITCODE
Start-Sleep -Seconds 2
$r.service_after_uninstall = [string](Get-Service WdgaEAM -ErrorAction SilentlyContinue).Status

Step 'cleanup'
Remove-Item 'C:\ProgramData\WdgaEAM', 'C:\Program Files\WdgaEAM', $Work -Recurse -Force -ErrorAction SilentlyContinue
$r.leftovers = @(@('C:\ProgramData\WdgaEAM', 'C:\Program Files\WdgaEAM') | Where-Object { Test-Path $_ })
Save 'guest.json' $r
Step 'finished'
'''


def _wait(desc, fn, timeout=120.0, every=2.0):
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
    raise TimeoutError(f"{desc} (last: {last!r})")


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def run_test(vm: Path, broker_host_url: str, broker_guest_url: str, timeout: int) -> int:
    shared = vm / "shared"
    exe = ROOT / "dist" / "eam-agent.exe"
    if not exe.exists():
        print("build the agent first: make agent-windows")
        return 2
    print("== waiting for the guest job runner (Windows may still be installing)")
    # mtime on the host, not the timestamp inside: the guest clock may be hours off
    _wait("guest runner alive", lambda: time.time() - (shared / "runner.json").stat().st_mtime < 30, timeout=timeout, every=10)
    runner = _read_json(shared / "runner.json")
    print(f"  guest {runner['host']} as {runner['user']} (elevated={runner['elevated']})")

    run_id = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    work = vm / "tests" / run_id
    out = shared / "results" / run_id
    payload = shared / "eamtest" / run_id
    payload.mkdir(parents=True)
    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=broker_host_url,
               EAM_BROKER_CA=str(vm / "tls" / "ca.crt"), EAM_AGENT_BROKER_URL=broker_guest_url,
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT))
    py = [sys.executable, "-m", "eam_server"]
    server = None
    report: dict = {"run_id": run_id, "checks": {}}
    checks = report["checks"]

    def check(name: str, ok: bool, detail=None):
        checks[name] = {"ok": bool(ok), "detail": detail}
        print(f"  {'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail not in (None, "") else ""))

    try:
        print("== host: server + agent config (TLS, dry-run-only)")
        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True, capture_output=True)
        subprocess.run(py + ["create-token", "--label", f"winvm {run_id}", "--dry-run-only", "--no-tamper-protection", "--out", str(payload / "eam-agent.json")],
                       env=env, cwd=ROOT / "server", check=True, capture_output=True)
        shutil.copy2(exe, payload / "eam-agent.exe")
        log = open(work / "server.log", "w")
        server = subprocess.Popen(py + ["serve"], env=env, cwd=ROOT / "server", stdout=log, stderr=log)
        base = f"http://127.0.0.1:{HTTP_PORT}"
        _wait("server connected to TLS broker", lambda: httpx.get(base + "/healthz").json()["mqtt"], timeout=60)
        c = httpx.Client(base_url=base, follow_redirects=True, timeout=30)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
        r = c.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf": csrf})
        csrf = re.search(r'name="csrf" value="([^"]+)"', r.text).group(1)

        print("== guest: install agent service")
        (shared / "jobs" / f"{run_id}.ps1").write_text(GUEST_JOB.replace("__ID__", run_id), encoding="utf-8")
        dev_id = _wait("device enrolled (pending) over TLS",
                       lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1),
                       timeout=300, every=3)
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        page = lambda tab="overview": c.get(f"/devices/{dev_id}?tab={tab}").text  # noqa: E731
        _wait("inventory from real Windows", lambda: "No inventory received yet" not in page("hardware"), timeout=240, every=3)

        # read the stored inventory straight from the (encrypted) database
        sys.path.insert(0, str(ROOT / "server"))
        os.environ["EAM_DATA_DIR"] = env["EAM_DATA_DIR"]
        from eam_server.config import Settings, load_keys  # noqa: PLC0415
        from eam_server.db import make_engine  # noqa: PLC0415
        from eam_server.models import Device  # noqa: PLC0415
        from sqlmodel import Session  # noqa: PLC0415
        settings = Settings()
        engine = make_engine(settings.db_path, load_keys(settings).db_key)

        def device() -> Device:
            with Session(engine) as s:
                return s.get(Device, dev_id)

        print("== commands")
        for action in ("ping", "inventory.refresh", "escrow.refresh"):
            c.post(f"/devices/{dev_id}/command", data={"action": action, "csrf": csrf})
        _wait("3 commands finished", lambda: c.get(f"/devices/{dev_id}/commands").text.count('pill ok') +
              c.get(f"/devices/{dev_id}/commands").text.count('pill bad') >= 3, timeout=180, every=3)
        cmds = c.get(f"/devices/{dev_id}/commands").text
        time.sleep(3)
        dev = device()
        inv = dev.inv()
        report["inventory"] = inv
        report["capabilities"] = dev.caps()
        hello_before = dev.last_hello_ts
        (payload / "host-done.flag").write_text("ok")

        print("== guest: crash -> SCM restart -> reconnect")
        _wait("guest crash test done", lambda: (out / "crash-done.flag").exists(), timeout=180, every=2)
        _wait("restarted agent reconnected (new hello)", lambda: (d := device()).online and d.last_hello_ts > hello_before,
              timeout=120, every=3)
        (payload / "host-done2.flag").write_text("ok")
        _wait("guest job finished", lambda: (out / "done.json").exists(), timeout=300, every=3)

        guest = _read_json(out / "guest.json")
        report["guest"] = guest
        report["windows"] = _read_json(out / "windows.json")

        print("\n== results")
        hw, os_, users, net = (inv.get(k) or {} for k in ("hardware", "os", "users", "network"))
        check("service installed + running", guest.get("install_exit") == 0 and guest.get("service_after_install") == "Running",
              guest.get("install_output"))
        check("auto-start + restart-on-failure configured", "AUTO_START" in guest.get("sc_qc", "") and "RESTART" in guest.get("sc_qfailure", ""))
        check("runs as LocalSystem", "LocalSystem" in guest.get("sc_qc", ""))
        check("inventory: OS", bool(os_.get("caption") and os_.get("build")), f"{os_.get('caption')} {os_.get('display_version')} build {os_.get('build')}")
        check("inventory: hardware", bool(hw.get("cpu") and hw.get("ram_bytes") and hw.get("disks")),
              f"{hw.get('manufacturer')} {hw.get('model')}, {hw.get('cpu')}, {round((hw.get('ram_bytes') or 0) / 2**30, 1)} GiB, {len(hw.get('disks') or [])} disk(s), serial={hw.get('serial')!r}")
        check("inventory: software list", len(inv.get("software") or []) > 0, f"{len(inv.get('software') or [])} entries")
        check("inventory: hotfixes", len(os_.get("hotfixes") or []) > 0, f"{len(os_.get('hotfixes') or [])}")
        check("inventory: local users", len(users.get("local") or []) > 0,
              f"console={users.get('console_user')!r}, local={[u['name'] for u in users.get('local') or []]}")
        check("inventory: network adapters", len(net.get("adapters") or []) > 0,
              f"{[a.get('ips') for a in net.get('adapters') or []]}, public_ip={net.get('public_ip')!r}")
        check("inventory: location (IP)", bool(inv.get("location")), (inv.get("location") or {}).get("city"))
        bl_errors = [e for e in inv.get("errors") or [] if e.startswith("bitlocker")]
        check("inventory: BitLocker status readable", not bl_errors and bool(inv.get("bitlocker")),
              bl_errors or [f"{v.get('mount')} {v.get('volume_status')}/{v.get('protection_status')}" for v in inv.get("bitlocker") or []])
        check("commands: ping / inventory.refresh / escrow.refresh", cmds.count("pill ok") >= 3,
              "; ".join(re.findall(r'class="bad-text">([^<]+)<', cmds)) or None)
        caps = report["capabilities"]
        check("capabilities reported", "edition" in caps,
              f"bitlocker={caps.get('bitlocker')} tpm={caps.get('tpm')} mdm_wipe={caps.get('mdm_wipe')} edition={caps.get('edition')} container={caps.get('is_container')}")
        check("crash -> SCM restarted service", guest.get("restarted_after_crash") is True,
              f"pid {guest.get('pid_before')} -> {guest.get('pid_after')}")
        check("state file DPAPI-protected (no plaintext keys)", guest.get("state_plaintext_visible") is False, f"{guest.get('state_size')} bytes")
        acl = guest.get("acl_programdata", "")
        check("data dir ACL: SYSTEM + Administrators only", "Users" not in acl and "Everyone" not in acl,
              " | ".join(line.strip() for line in acl.splitlines()[:3]))
        check("uninstall removes service", guest.get("uninstall_exit") == 0 and not guest.get("service_after_uninstall"))
        check("no leftovers", not guest.get("leftovers"))
        agent_log = (out / "agent.log").read_text(encoding="utf-8", errors="replace") if (out / "agent.log").exists() else ""
        warns = [line for line in agent_log.splitlines() if "level=WARN" in line or "level=ERROR" in line]
        check("agent log without warnings/errors", not warns, warns[:5] or None)
        report["agent_log_warnings"] = warns
        if inv.get("errors"):
            print("  note: inventory partial errors:", inv["errors"])
        failed = [k for k, v in checks.items() if not v["ok"]]
        print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed" + (f"; failed: {failed}" if failed else ""))
        return 1 if failed else 0
    except TimeoutError as e:
        print("TIMEOUT:", e)
        report["error"] = str(e)
        return 1
    finally:
        if server:
            server.terminate()
            server.wait(10)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.json").write_text(json.dumps(report, indent=2, default=str))
        print("report:", out / "report.json")
