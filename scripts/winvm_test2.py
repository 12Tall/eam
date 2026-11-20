"""Phase 2 test in the dedicated Windows VM (vTPM): BitLocker, lock, unlock, lost device cycle.

    uv run --project server python scripts/winvm.py test2          (make winvm-test2)

Everything is driven like an admin would: commands through the real server over the TLS broker.
The BitLocker recovery screen is answered by typing the escrowed key on the VM keyboard (QEMU
monitor). The VM is restored to the `clean` snapshot afterwards (set KEEP_VM=1 to skip)."""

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

ROOT = Path(__file__).resolve().parents[1]
HTTP_PORT = 18091
ADMIN_PW = "winvm-test2-admin-pw"

INSTALL_JOB = r'''
$Src = "$Share\eamtest\__ID__"
$Work = "C:\EAMTest\run-__ID__"
New-Item -ItemType Directory -Force $Work | Out-Null
Copy-Item "$Src\eam-agent.exe", "$Src\eam-agent.json" $Work -Force
& "$Work\eam-agent.exe" install --config "$Work\eam-agent.json"
"exit=$LASTEXITCODE"
'''

CLEANUP_JOB = r'''
& 'C:\Program Files\WdgaEAM\eam-agent.exe' uninstall
Remove-Item 'C:\ProgramData\WdgaEAM', 'C:\Program Files\WdgaEAM' -Recurse -Force -ErrorAction SilentlyContinue
'''


class Fail(Exception):
    pass


def wait(desc, fn, timeout=120.0, every=3.0):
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
    raise Fail(f"timeout: {desc} (last: {last!r})")


def run_test2(vm: Path, broker_host_url: str, broker_guest_url: str, timeout: int) -> int:
    exe = ROOT / "dist" / "eam-agent.exe"
    run_id = "p2-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    work = vm / "tests" / run_id
    out = vm / "shared" / "results" / run_id
    payload = vm / "shared" / "eamtest" / run_id
    for d in (work, out, payload):
        d.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, EAM_DATA_DIR=str(work / "server"), EAM_BROKER_URL=broker_host_url,
               EAM_BROKER_CA=str(vm / "tls" / "ca.crt"), EAM_AGENT_BROKER_URL=broker_guest_url,
               EAM_ADMIN_USER="admin", EAM_ADMIN_PASSWORD=ADMIN_PW, EAM_HTTP_PORT=str(HTTP_PORT))
    py = [sys.executable, "-m", "eam_server"]
    checks: dict[str, dict] = {}
    server: subprocess.Popen | None = None

    def check(name, ok, detail=None):
        checks[name] = {"ok": bool(ok), "detail": detail}
        print(f"  {'PASS' if ok else 'FAIL'}: {name}" + (f" — {detail}" if detail not in (None, "") else ""))
        if not ok:
            raise Fail(name)

    def shot(name):
        try:
            winvm.screenshot(out / f"{name}.png")
        except Exception as e:  # noqa: BLE001
            print("  (screenshot failed:", e, ")")

    def start_server():
        nonlocal server
        log = open(work / "server.log", "a")
        server = subprocess.Popen(py + ["serve"], env=env, cwd=ROOT / "server", stdout=log, stderr=log)
        wait("server up + broker connected", lambda: httpx.get(base + "/healthz").json()["mqtt"], timeout=60, every=1)

    def stop_server():
        nonlocal server
        if server:
            server.terminate()
            server.wait(10)
            server = None

    base = f"http://127.0.0.1:{HTTP_PORT}"
    try:
        if not winvm._running():
            winvm.up()
        wait("guest runner alive", lambda: winvm.runner_alive(30), timeout=timeout, every=5)

        print("== host: server (heartbeat 30 s) + agent config (real mode, not dry-run-only)")
        subprocess.run(py + ["init"], env=env, cwd=ROOT / "server", check=True, capture_output=True)
        subprocess.run(py + ["create-token", "--label", run_id, "--out", str(payload / "eam-agent.json")],
                       env=env, cwd=ROOT / "server", check=True, capture_output=True)
        shutil.copy2(exe, payload / "eam-agent.exe")
        sys.path.insert(0, str(ROOT / "server"))
        os.environ["EAM_DATA_DIR"] = env["EAM_DATA_DIR"]
        from eam_server import services as svc  # noqa: PLC0415
        from eam_server.config import Settings, load_keys  # noqa: PLC0415
        from eam_server.db import make_engine  # noqa: PLC0415
        from eam_server.models import Command, Device, RecoveryKey  # noqa: PLC0415
        from sqlmodel import Session, col, select  # noqa: PLC0415
        settings = Settings()
        keys = load_keys(settings)
        engine = make_engine(settings.db_path, keys.db_key)
        with Session(engine) as s:  # fast server heartbeats so a short offline-lock test cannot misfire
            svc.set_policy(s, {"heartbeat_s": 30, "inventory_s": 3600})
            s.commit()
        start_server()
        c = httpx.Client(base_url=base, follow_redirects=True, timeout=30)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.post("/login", data={"username": "admin", "password": ADMIN_PW, "csrf": csrf}).text).group(1)

        def device() -> Device:
            with Session(engine) as s:
                return s.get(Device, dev_id)

        def inv():
            return device().inv()

        def vol():
            return next((v for v in inv().get("bitlocker") or [] if v.get("mount") == "C:"), {})

        def keys_db():
            with Session(engine) as s:
                return list(s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev_id)).all())

        def command(action, dry=False, timeout_s=300, **params):
            form = {"action": action, "csrf": csrf, **({"dry_run": "true"} if dry else {}), **params}
            t0 = datetime.now(UTC)
            r = c.post(f"/devices/{dev_id}/command", data=form)
            if r.status_code != 200:
                raise Fail(f"{action}: HTTP {r.status_code} {r.text[:200]}")
            with Session(engine) as s:
                cmd_id = s.exec(select(Command.id).where(Command.device_id == dev_id, Command.action == action)
                                .order_by(col(Command.created_at).desc())).first()

            def finished():
                with Session(engine) as s:
                    x = s.get(Command, cmd_id)
                    return x if x.status in ("succeeded", "failed", "expired") else None
            x = wait(f"{action}{' (dry-run)' if dry else ''} finished", finished, timeout=timeout_s, every=2)
            res = x.result_obj()
            print(f"     -> {x.status}: {res.get('output') or ''} {res.get('error') or ''}".rstrip())
            return x.status == "succeeded", res, t0

        def refresh_until(desc, pred, timeout_s=600):
            def probe():
                command("inventory.refresh", timeout_s=120)
                time.sleep(4)
                return pred()
            return wait(desc, probe, timeout=timeout_s, every=10)

        def type_recovery_key():
            current = [k for k in keys_db() if not k.superseded_at and k.mount.upper() == "C:"]
            if not current:
                raise Fail("no current escrowed key")
            secret = svc.open_secret(keys.kek, current[-1])
            digits = secret.replace("-", "")
            winvm.monitor(*[f"sendkey {d}" for d in digits], "sendkey ret")
            return current[-1].protector_id

        def answer_recovery_screen(hello, label):
            """Like a person with the key: the pre-boot screen powers the PC off after ~1 min of
            inactivity, so power it back on if needed, then type the escrowed recovery password."""
            for attempt in range(3):
                if not winvm._running():
                    print("     VM powered itself off at the recovery screen (inactivity) - powering on")
                    winvm.compose("start", "windows")
                    time.sleep(10)
                time.sleep(30)  # firmware + boot manager -> BitLocker recovery screen
                shot(f"{label}-recovery-screen-{attempt}")
                if attempt == 0:
                    # A custom message adds a line, pushing "For more information..." down into this band.
                    px = winvm.screen_text_pixels(336, 360, 188, 820)
                    check(f"{label}: lost-device message on the recovery screen", px > 50, f"{px} text pixels")
                used = type_recovery_key()
                print(f"     typed escrowed recovery password of protector {used} (attempt {attempt + 1})")
                try:
                    wait("Windows booted with the escrowed key (new hello)",
                         lambda: device().online and device().last_hello_ts > hello, timeout=300, every=5)
                    return used
                except Fail:
                    shot(f"{label}-after-typing-{attempt}")
            raise Fail("could not get past the recovery screen")

        print("== install agent in the guest")
        (vm / "shared" / "jobs" / f"{run_id}-install.ps1").write_text(
            "param([string]$Share, [string]$Out)\n" + INSTALL_JOB.replace("__ID__", run_id), encoding="utf-8")
        dev_id = wait("device enrolled", lambda: (m := re.search(r'href="/devices/([a-z2-7]{24})"', c.get("/enrollments").text)) and m.group(1),
                      timeout=300)
        c.post(f"/devices/{dev_id}/approve", data={"csrf": csrf})
        wait("inventory received", lambda: bool(vol()), timeout=240)
        caps = device().caps()
        check("capabilities: BitLocker + TPM", caps.get("bitlocker") and caps.get("tpm"), caps)
        accounts_before = sorted(u["name"] for u in inv()["users"]["local"] if not u.get("disabled"))

        print("\n== A. dry-run of every phase-2 action changes nothing")
        for action, params in (("message.show", {"text": "dry"}), ("lock.os", {}), ("lock.recovery", {"reboot": "true"}),
                               ("unlock", {}), ("power.reboot", {}), ("bitlocker.enable", {"used_space_only": "true"}),
                               ("bitlocker.rotate", {})):
            ok, res, _ = command(action, dry=True, **params)
            # rotate / recovery lock need BitLocker on: their preconditions refuse even in dry-run
            expect_ok = action not in ("bitlocker.rotate", "lock.recovery")
            check(f"dry-run {action}", ok == expect_ok and (res.get("dry_run") or not expect_ok), res.get("output") or res.get("error"))
        check("dry-run left C: decrypted", vol().get("volume_status") == "FullyDecrypted", vol())

        print("\n== B. message + BitLocker enable (escrow first)")
        ok, res, _ = command("message.show", title="EAM test", text="Hello from WDGA EAM")
        check("message.show", ok, res.get("error"))
        ok, res, t_enable = command("bitlocker.enable", used_space_only="true", method="XtsAes256", timeout_s=400)
        check("bitlocker.enable started", ok, res.get("output") or res.get("error"))
        pid = res["data"]["protector_id"]
        k = next((k for k in keys_db() if k.protector_id == pid), None)
        check("recovery password escrowed before encryption", k is not None and k.created_at <= datetime.now(UTC), pid)
        refresh_until("C: FullyEncrypted + protection On",
                      lambda: vol().get("volume_status") == "FullyEncrypted" and vol().get("protection_status") == "On", timeout_s=1200)
        check("TPM + recovery protectors", {p["type"] for p in vol()["protectors"]} >= {"Tpm", "RecoveryPassword"}, vol()["protectors"])

        print("\n== C. rotate recovery password")
        ok, res, _ = command("bitlocker.rotate")
        check("bitlocker.rotate", ok, res.get("output") or res.get("error"))
        new_id = res["data"]["protector_id"]
        wait("old key superseded, new key current", lambda: {(x.protector_id, x.superseded_at is None) for x in keys_db()} >= {(pid, False), (new_id, True)})

        print("\n== D. lock.os -> unlock -> reboot")
        ok, res, _ = command("lock.os", text="EAM test lock")
        check("lock.os", ok, res.get("output") or res.get("error"))
        refresh_until("all local accounts disabled", lambda: all(u.get("disabled") for u in inv()["users"]["local"]), timeout_s=180)
        shot("D-lock-os")
        ok, res, _ = command("unlock")
        check("unlock (OS)", ok, res.get("output") or res.get("error"))
        refresh_until("accounts restored", lambda: sorted(u["name"] for u in inv()["users"]["local"] if not u.get("disabled")) == accounts_before,
                      timeout_s=180)
        hello = device().last_hello_ts
        ok, res, _ = command("power.reboot")
        check("power.reboot", ok, res.get("output"))
        wait("agent back after reboot (new hello)", lambda: device().online and device().last_hello_ts > hello, timeout=420, every=5)
        wait("autologon + runner back", lambda: winvm.runner_alive(30), timeout=300, every=5)

        print("\n== E. lost device: lock.recovery -> recovery screen -> type escrowed key -> unlock")
        hello = device().last_hello_ts
        ok, res, _ = command("lock.recovery", text="EAM TEST: device reported lost. Call IT 555-0100", reboot="true")
        check("lock.recovery", ok, res.get("output") or res.get("error"))
        wait("device went offline", lambda: not device().online, timeout=180, every=3)
        used = answer_recovery_screen(hello, "E")
        check("Windows only booted with the escrowed key", True, used)
        ok, res, _ = command("unlock", timeout_s=400)
        check("unlock (recovery)", ok, res.get("output") or res.get("error"))
        refresh_until("TPM protector restored", lambda: any(p["type"] == "Tpm" for p in vol()["protectors"]), timeout_s=240)
        check("recovery password rotated after use", any(x.protector_id == used and x.superseded_at for x in keys_db()), used)
        hello = device().last_hello_ts
        command("power.reboot")
        wait("reboots WITHOUT a key again (TPM unlock)", lambda: device().online and device().last_hello_ts > hello, timeout=420, every=5)
        wait("runner back", lambda: winvm.runner_alive(30), timeout=300, every=5)

        print("\n== F. offline auto-lock (policy: 2 min offline, server stopped)")
        r = c.post("/settings/policy", data={"heartbeat_s": 30, "inventory_h": 1, "offline_lock_days": 0,
                                             "offline_lock_minutes": 2, "csrf": csrf})
        check("policy pushed", r.status_code == 200)
        time.sleep(10)
        hello = device().last_hello_ts
        stop_server()
        print("     server stopped; waiting for the agent to lock itself …")
        time.sleep(240)
        shot("F-offline-lock")
        start_server()
        csrf = re.search(r'name="csrf" value="([^"]+)"', c.post("/login", data={"username": "admin", "password": ADMIN_PW,
                         "csrf": re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)}).text).group(1)
        time.sleep(20)
        check("agent locked itself (offline, did not come back)", not device().online and device().last_hello_ts == hello)
        answer_recovery_screen(hello, "F")
        with Session(engine) as s:
            from eam_server.models import DeviceEvent  # noqa: PLC0415
            ev = s.exec(select(DeviceEvent).where(DeviceEvent.device_id == dev_id, DeviceEvent.kind == "agent.offline_lock")).first()
        check("server got the offline_lock event", ev is not None)
        c.post("/settings/policy", data={"heartbeat_s": 30, "inventory_h": 1, "offline_lock_days": 0, "csrf": csrf})
        ok, res, _ = command("unlock", timeout_s=400)
        check("unlock after offline lock", ok, res.get("output") or res.get("error"))

        failed = [k for k, v in checks.items() if not v["ok"]]
        print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
        return 1 if failed else 0
    except Fail as e:
        print("FAILED:", e)
        shot("failure")
        return 1
    finally:
        stop_server()
        (out / "report.json").write_text(json.dumps({"run_id": run_id, "checks": checks}, indent=2, default=str))
        print("report:", out / "report.json")
        if os.environ.get("KEEP_VM") != "1":
            print("== restoring snapshot 'clean'")
            winvm.snapshot("clean", restore=True)
