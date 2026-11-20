"""Phase 4b test in the dedicated Windows VM: signed MSI install, msiexec removal needs the uninstall
code, server key rotation, Authenticode publisher pinning for agent updates.

    uv run --project server python scripts/winvm.py test5          (make winvm-test5)

  A  trust the *test* code-signing CA in the guest (Root + TrustedPublisher)
  B  msiexec /i (signed MSI, CONFIG=...) -> service installed, binary signature Valid, enrolls
  C  msiexec /x without UNINSTALLCODE -> fails (1603), agent stays
  D  server key rotation -> the device switches to generation 1 and keeps working
  E  agent.update to an UNSIGNED build -> refused (publisher pinning); to a build signed by the same
     publisher -> accepted
  F  msiexec /x UNINSTALLCODE=<code> -> services and files gone

The VM is restored to the `clean` snapshot at the end (KEEP_VM=1 skips that)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import httpx

import devsign
import package
import winvm
from winvm_test2 import Fail, wait

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT, ENDPOINT_PORT = 18095, 18448
ADMIN_PW = "winvm-test5-admin-pw"
V1, V_UNSIGNED, V2 = "0.4.1", "0.4.1-unsigned", "0.4.2"
EXE = r"C:\Program Files\WdgaEAM\eam-agent.exe"


def msiexec(args: str, log: str) -> str:
    """PowerShell snippet: run msiexec, print its exit code."""
    return (f"$p = Start-Process msiexec.exe -ArgumentList '{args} /qn /l*v {log}' -Wait -PassThru\n"
            "'msi_exit=' + $p.ExitCode\n")


def run_test5(vm: Path, broker_host_url: str, broker_guest_url: str, timeout: int) -> int:
    from winvm_test3 import lan_ip  # noqa: PLC0415
    run_id = "p5-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    work = vm / "tests" / run_id
    out = vm / "shared" / "results" / run_id
    payload = vm / "shared" / "eamtest" / run_id
    for d in (work, out, payload):
        d.mkdir(parents=True, exist_ok=True)
    ip = lan_ip()
    sign_dir = vm / "sign"
    pfx = devsign.ensure(sign_dir)
    pass_file = sign_dir / "test-codesign.pass"
    _, msi1 = package.build(V1, work / "v1", pfx, pass_file, None)
    unsigned, _ = package.build(V_UNSIGNED, work / "unsigned", None, None, None)
    signed2, _ = package.build(V2, work / "v2", pfx, pass_file, None)
    shutil.copy2(msi1, payload / "eam-agent.msi")
    shutil.copy2(sign_dir / "test-codesign-ca.crt", payload / "test-ca.crt")

    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=broker_host_url,
               EAM_BROKER_CA=str(vm / "tls" / "ca.crt"), EAM_AGENT_BROKER_URL=broker_guest_url,
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT),
               EAM_ENDPOINT_BIND=ip, EAM_ENDPOINT_PORT=str(ENDPOINT_PORT), EAM_PUBLIC_IP_DETECT="0", EAM_UPNP="0")
    py = [sys.executable, "-m", "eam_server"]
    checks: dict[str, dict] = {}
    server: subprocess.Popen | None = None
    base = f"http://127.0.0.1:{HTTP_PORT}"
    local = rf"C:\EAMTest\{run_id}"

    def check(name, ok, detail=None, fatal=True):
        checks[name] = {"ok": bool(ok), "detail": detail}
        print(f"  {'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail not in (None, "") else ""))
        if not ok and fatal:
            raise Fail(name)

    try:
        if not winvm._running():
            winvm.up()
        wait("guest runner alive", lambda: winvm.runner_alive(30), timeout=timeout, every=5)
        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True, capture_output=True)
        subprocess.run(py + ["create-token", "--label", run_id, "--out", str(payload / "eam-agent.json")],
                       env=env, cwd=ROOT / "server", check=True, capture_output=True)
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

        def events():
            with Session(engine) as s:
                return [e.kind for e in s.exec(select(DeviceEvent).where(DeviceEvent.device_id == dev_id)).all()]

        def last_cmd(action, wait_s, label):
            with Session(engine) as s:
                cid = s.exec(select(Command.id).where(Command.device_id == dev_id, Command.action == action)
                             .order_by(col(Command.created_at).desc())).first()

            def done():
                with Session(engine) as s:
                    x = s.get(Command, cid)
                    return x if x.status in ("succeeded", "failed", "expired", "cancelled") else None
            x = wait(f"{label} finished", done, timeout=wait_s, every=2)
            res = x.result_obj()
            print(f"     -> {x.status}: {res.get('output') or ''} {res.get('error') or ''}".rstrip()[:300])
            return x.status == "succeeded", res

        def update_to(ver, exe_path):
            r = c.post("/builds", data={"version": ver, "csrf": csrf},
                       files={"file": ("eam-agent.exe", exe_path.read_bytes(), "application/octet-stream")})
            build_id = re.findall(r'/builds/([0-9a-f]{32})/deploy', r.text)[0]
            c.post(f"/devices/{dev_id}/update", data={"build_id": build_id, "csrf": csrf})
            return last_cmd("agent.update", 300, f"agent.update -> {ver}")

        print("\n== A. trust the test code-signing CA in the guest")
        st = winvm.run_ps(rf"""New-Item -ItemType Directory -Force '{local}' | Out-Null
Copy-Item "$Share\eamtest\{run_id}\*" '{local}' -Force
$null = Import-Certificate -FilePath '{local}\test-ca.crt' -CertStoreLocation Cert:\LocalMachine\Root
$null = Import-Certificate -FilePath '{local}\test-ca.crt' -CertStoreLocation Cert:\LocalMachine\TrustedPublisher
'msi_sig=' + (Get-AuthenticodeSignature '{local}\eam-agent.msi').Status""")
        check("signed MSI verifies in Windows", "msi_sig=Valid" in st, st.strip().splitlines()[-1])

        print("\n== B. msiexec /i")
        st = winvm.run_ps(msiexec(rf'/i {local}\eam-agent.msi CONFIG={local}\eam-agent.json', rf"{local}\install.log")
                          + "'svc=' + (Get-Service WdgaEAM).Status; 'guard=' + (Get-Service WdgaEAMGuard).Status\n"
                          + f"'exe_sig=' + (Get-AuthenticodeSignature '{EXE}').Status\n", timeout=300)
        print("     ", " ".join(st.split()))
        check("MSI install succeeded, services running", "msi_exit=0" in st and "svc=Running" in st and "guard=Running" in st)
        check("installed agent signature Valid", "exe_sig=Valid" in st)
        dev_id = wait("device enrolled", lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1),
                      timeout=300)
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        wait("agent online + reported version", lambda: device().online and device().agent_version == V1, timeout=240, every=3)

        print("\n== C. msiexec /x without the uninstall code")
        st = winvm.run_ps(msiexec(rf'/x {local}\eam-agent.msi', rf"{local}\remove-nocode.log")
                          + "'svc=' + (Get-Service WdgaEAM -ErrorAction SilentlyContinue).Status\n", timeout=300)
        check("removal without the code fails and rolls back", "msi_exit=1603" in st and "svc=Running" in st, " ".join(st.split()))

        print("\n== D. server key rotation")
        c.post("/settings/rotate-keys", data={"confirm": "ROTATE", "csrf": csrf})
        wait("device switched to key generation 1", lambda: device().server_gen == 1, timeout=180, every=3)
        c.post(f"/devices/{dev_id}/command", data={"action": "ping", "csrf": csrf})
        ok, _ = last_cmd("ping", 120, "ping under the new keys")
        check("commands work under the rotated keys", ok and "server_keys.switched" in events())

        print("\n== E. agent.update: publisher pinning")
        ok, res = update_to(V_UNSIGNED, unsigned)
        check("unsigned build refused", not ok and "not validly signed" in (res.get("error") or ""), (res.get("error") or "")[:140])
        check("agent still on the signed version", device().agent_version == V1)
        hello = device().last_hello_ts
        ok, res = update_to(V2, signed2)
        check("build signed by the same publisher accepted", ok, res.get("output") or res.get("error"))
        wait("agent runs the new version", lambda: device().agent_version == V2 and device().last_hello_ts > hello, timeout=300, every=3)

        print("\n== F. msiexec /x with the uninstall code")
        code = svc.uninstall_code(keys.kek, dev_id)
        st = winvm.run_ps(msiexec(rf'/x {local}\eam-agent.msi UNINSTALLCODE={code}', rf"{local}\remove.log")
                          + "'svc=' + [string](Get-Service WdgaEAM -ErrorAction SilentlyContinue).Status\n"
                          + "'guard=' + [string](Get-Service WdgaEAMGuard -ErrorAction SilentlyContinue).Status\n"
                          + f"'exe=' + (Test-Path '{EXE}')\n", timeout=400)
        print("     ", " ".join(st.split()))
        check("MSI removal with the code: services and binary gone", "msi_exit=0" in st and re.search(r"^svc=\s*$", st, re.M)
              and re.search(r"^guard=\s*$", st, re.M) and "exe=False" in st)
        wait("console got the uninstall event", lambda: "agent.uninstalled" in events(), timeout=120, every=3)

        failed = [k for k, v in checks.items() if not v["ok"]]
        print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
        return 1 if failed else 0
    except Fail as e:
        print("FAILED:", e)
        try:
            winvm.screenshot(out / "failure.png")
        except Exception:  # noqa: BLE001
            pass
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
