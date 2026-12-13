"""Dedicated Windows test VM for EAM (dockur/windows + TLS Mosquitto).

    uv run --project server python scripts/winvm.py up       # create/start VM + TLS broker
    uv run --project server python scripts/winvm.py status   # container + guest runner state
    uv run --project server python scripts/winvm.py test     # run the agent test inside Windows
    uv run --project server python scripts/winvm.py test2    # phase 2: BitLocker + lock (vTPM)
    uv run --project server python scripts/winvm.py test3    # phase 3: data transfer + erase
    uv run --project server python scripts/winvm.py test4    # phase 4: tamper protection, rollback, uninstall code
    uv run --project server python scripts/winvm.py test5    # phase 4: signed MSI, key rotation, publisher pinning
    uv run --project server python scripts/winvm.py down     # stop (disk is kept)
    uv run --project server python scripts/winvm.py snapshot NAME | restore NAME | snapshots
    uv run --project server python scripts/winvm.py screenshot FILE.png

Data lives in .vm/ (git-ignored): storage/ (VM disk), shared/ (\\\\host.lan\\Data in the guest),
tls/ (private test CA + broker cert), compose.env (random VM password).
First `up` downloads Windows 11 LTSC (~4.7 GB) and installs it unattended (~20-40 min)."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

from eam_server import identity


ROOT = Path(__file__).resolve().parents[1]
VM = ROOT / ".vm"
COMPOSE = ROOT / "deploy" / "winvm" / "compose.yaml"
BROKER_GUEST_URL = "mqtts://172.31.250.20:8883"   # as seen from the Windows guest
BROKER_HOST_URL = "mqtts://127.0.0.1:18883"        # as seen from the host (server)


def compose(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    env = dict(os.environ, EAM_VM_ROOT=str(VM), EAM_VM_NAME=identity.VM_NAME,
               EAM_VM_BROKER_NAME=identity.VM_BROKER_NAME)
    env.update(dict(line.split("=", 1) for line in (VM / "compose.env").read_text().split() if "=" in line))
    return subprocess.run(["docker", "compose", "-f", str(COMPOSE), *args], env=env, check=check,
                          capture_output=capture, text=True)


def _write(path: Path, data: bytes, mode: int) -> None:
    path.write_bytes(data)
    path.chmod(mode)


def ensure_tls() -> None:
    """Private test CA + broker certificate valid for the host (127.0.0.1) and guest (172.31.250.20) addresses."""
    import devtls  # noqa: PLC0415

    devtls.ensure(VM / "tls", ips=["172.31.250.20"], dns=[identity.VM_BROKER_NAME])


def up() -> None:
    for d in ("storage", "shared/jobs", "shared/results"):
        (VM / d).mkdir(parents=True, exist_ok=True)
    env_file = VM / "compose.env"
    if not env_file.exists():
        _write(env_file, f"EAM_VM_PASSWORD={secrets.token_urlsafe(18)}\n".encode(), 0o600)
    ensure_tls()
    compose("up", "-d")
    print("VM starting. Web console: http://127.0.0.1:18007  (first boot installs Windows, 20-40 min)")


IMAGE = "ghcr.io/dockur/windows@sha256:16fd7c39a3e48bb946d29c59dc6015942e5b900a1fa5d7e5552053bfc48ee2ea"
CONTAINER = identity.VM_NAME
STATE_FILES = ("windows.vars", "windows.tpm")   # UEFI variables + TPM state belong to a disk snapshot


def qemu_img(*args: str) -> str:
    """Run qemu-img from the dockur image against .vm/storage (VM must be stopped)."""
    r = subprocess.run(["docker", "run", "--rm", "--entrypoint", "qemu-img", "-v", f"{VM / 'storage'}:/storage",
                        IMAGE, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    return r.stdout


def _running() -> bool:
    r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", CONTAINER], capture_output=True, text=True)
    return r.stdout.strip() == "true"


def snapshot(name: str, restore: bool = False) -> None:
    """Offline snapshot of disk + UEFI vars + TPM state (stops and restarts the VM)."""
    was_running = _running()
    if was_running:
        compose("stop", "windows")
    snapdir = VM / "snapshots" / name
    storage = VM / "storage"
    if restore:
        if not snapdir.exists():
            raise SystemExit(f"no snapshot {name!r}")
        qemu_img("snapshot", "-a", name, "/storage/data.qcow2")
        for f in STATE_FILES:
            if (snapdir / f).exists():
                shutil.copy2(snapdir / f, storage / f)
            else:
                (storage / f).unlink(missing_ok=True)
        print(f"restored snapshot {name}")
    else:
        if name in qemu_img("snapshot", "-l", "/storage/data.qcow2"):
            qemu_img("snapshot", "-d", name, "/storage/data.qcow2")
        qemu_img("snapshot", "-c", name, "/storage/data.qcow2")
        snapdir.mkdir(parents=True, exist_ok=True)
        for f in STATE_FILES:
            if (storage / f).exists():
                shutil.copy2(storage / f, snapdir / f)
        print(f"created snapshot {name}")
    if was_running:
        compose("start", "windows")


def monitor(*commands: str) -> str:
    """Send QEMU HMP commands (e.g. 'sendkey ret') via the monitor port inside the container."""
    script = "exec 3<>/dev/tcp/127.0.0.1/7100; sleep 0.3; " + "; ".join(
        f"printf '%s\\n' {json.dumps(c)} >&3; sleep 0.15" for c in commands) + "; sleep 0.3; timeout 1 cat <&3 || true"
    # the monitor is a telnet server: its output contains IAC negotiation bytes, so decode leniently
    r = subprocess.run(["docker", "exec", CONTAINER, "bash", "-c", script], capture_output=True)
    return r.stdout.decode("utf-8", errors="replace")


KEYMAP = {**{str(d): str(d) for d in range(10)}, "-": "minus", "\n": "ret"}


def type_text(text: str) -> None:
    """Type digits/dashes/Enter on the VM keyboard (used for the BitLocker recovery screen)."""
    for ch in text:
        monitor(f"sendkey {KEYMAP[ch]}")
        time.sleep(0.05)


def screenshot(path: Path) -> Path:
    monitor("screendump /storage/.screen.png -f png")
    time.sleep(1)
    shutil.copy2(VM / "storage" / ".screen.png", path)
    return path


def run_ps(script: str, timeout: float = 300) -> str:
    """Run a PowerShell snippet in the guest via the job runner; returns its output (job.log)."""
    job_id = "ps-" + time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    # UTF-8 *with* BOM: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page (breaks non-ASCII paths)
    (VM / "shared" / "jobs" / f"{job_id}.ps1").write_text("param([string]$Share, [string]$Out)\n" + script, encoding="utf-8-sig")
    out = VM / "shared" / "results" / job_id
    deadline = time.time() + timeout
    while not (out / "done.json").exists():
        if time.time() > deadline:
            raise TimeoutError(f"guest job {job_id} did not finish")
        time.sleep(1)
    raw = (out / "job.log").read_bytes()
    return raw.decode("utf-16" if raw[:2] == b"\xff\xfe" else "utf-8", errors="replace")


def runner_alive(max_age: float = 60) -> bool:
    """Judged by the file's mtime on the host: the guest clock may be hours off."""
    try:
        return time.time() - (VM / "shared" / "runner.json").stat().st_mtime < max_age
    except OSError:
        return False


def screen_text_pixels(y0: int, y1: int, x0: int, x1: int) -> int:
    """Count near-white pixels in a screen region (PPM screendump; no image library needed)."""
    monitor("screendump /storage/.screen.ppm")
    time.sleep(1)
    data = (VM / "storage" / ".screen.ppm").read_bytes()
    fields, pos = [], 0
    while len(fields) < 4:  # P6 <w> <h> <max>
        while data[pos:pos + 1].isspace():
            pos += 1
        start = pos
        while not data[pos:pos + 1].isspace():
            pos += 1
        fields.append(data[start:pos])
    w = int(fields[1])
    pix = data[pos + 1:]
    n = 0
    for y in range(y0, y1):
        row = pix[(y * w + x0) * 3:(y * w + x1) * 3]
        n += sum(1 for i in range(0, len(row), 3) if row[i] > 200 and row[i + 1] > 200 and row[i + 2] > 200)
    return n


def status() -> dict:
    ps = compose("ps", "--format", "json", check=False, capture=True).stdout
    rows = [json.loads(line) for line in ps.splitlines() if line.strip().startswith("{")]
    runner = VM / "shared" / "runner.json"
    info = {"containers": {r["Name"]: r["State"] for r in rows}}
    if runner.exists():
        try:
            info["runner"] = json.loads(runner.read_text(encoding="utf-8-sig"))
        except ValueError:
            info["runner"] = "unreadable"
    print(json.dumps(info, indent=2))
    return info


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["up", "status", "down", "test", "test2", "test3", "test4", "test5", "snapshot", "restore", "snapshots", "screenshot", "ps"])
    ap.add_argument("arg", nargs="?")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    if a.cmd == "up":
        up()
    elif a.cmd == "status":
        status()
    elif a.cmd == "down":
        compose("stop")
    elif a.cmd == "test":
        from winvm_test import run_test  # noqa: PLC0415
        return run_test(VM, BROKER_HOST_URL, BROKER_GUEST_URL, a.timeout)
    elif a.cmd == "test2":
        from winvm_test2 import run_test2  # noqa: PLC0415
        return run_test2(VM, BROKER_HOST_URL, BROKER_GUEST_URL, a.timeout)
    elif a.cmd == "test3":
        from winvm_test3 import run_test3  # noqa: PLC0415
        return run_test3(VM, BROKER_HOST_URL, BROKER_GUEST_URL, a.timeout)
    elif a.cmd == "test4":
        from winvm_test4 import run_test4  # noqa: PLC0415
        return run_test4(VM, BROKER_HOST_URL, BROKER_GUEST_URL, a.timeout)
    elif a.cmd == "test5":
        from winvm_test5 import run_test5  # noqa: PLC0415
        return run_test5(VM, BROKER_HOST_URL, BROKER_GUEST_URL, a.timeout)
    elif a.cmd in ("snapshot", "restore"):
        snapshot(a.arg or "clean", restore=a.cmd == "restore")
    elif a.cmd == "snapshots":
        print(qemu_img("snapshot", "-l", "-U", "/storage/data.qcow2"))
    elif a.cmd == "ps":
        print(run_ps(a.arg or "$PSVersionTable.PSVersion", a.timeout))
    elif a.cmd == "screenshot":
        print(screenshot(Path(a.arg or "vm.png")))
    return 0


sys.path.insert(0, str(Path(__file__).parent))

if __name__ == "__main__":
    sys.exit(main())
