"""Build the Windows agent, sign it, and wrap it in an MSI (all on Linux).

    uv run --project server python scripts/package.py --version 0.4.0 [--pfx FILE --pass-file FILE] [--timestamp URL] [--out dist/pkg]
    make package VERSION=0.4.0 [SIGN_PFX=... SIGN_PASS_FILE=...]

Outputs <out>/eam-agent.exe and <out>/eam-agent-<version>.msi (both signed when a PFX is given).
Tools run in the eam-build-tools image (deploy/build/Dockerfile: wixl, msitools, osslsigncode)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from eam_server import identity

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "eam-build-tools:1"


def _user() -> str:
    """Rootless Docker maps container root to the calling user; rootful Docker needs our uid:gid."""
    info = subprocess.run(["docker", "info", "-f", "{{.SecurityOptions}}"], capture_output=True, text=True).stdout
    return "0:0" if "rootless" in info else f"{os.getuid()}:{os.getgid()}"


def docker(*args: str, work: Path) -> subprocess.CompletedProcess:
    r = subprocess.run(["docker", "run", "--rm", "-u", _user(), "-v", f"{work}:/work", IMAGE, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"{args[0]} failed: {r.stdout}{r.stderr}")
    return r


def msi_version(v: str) -> str:
    """MSI ProductVersion needs a.b.c (numbers only): 0.4.0-rc1+x -> 0.4.0."""
    core = v.split("-")[0].split("+")[0]
    parts = [p for p in core.split(".") if p.isdigit()][:3]
    return ".".join(parts + ["0"] * (3 - len(parts)))


def build(version: str, out: Path, pfx: Path | None, pass_file: Path | None, timestamp: str | None) -> tuple[Path, Path]:
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        subprocess.run(["docker", "build", "-q", "-t", IMAGE, str(ROOT / "deploy" / "build")], check=True)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="eam-pkg-", dir=out) as tmp:
        work = Path(tmp)
        env = dict(os.environ, GOOS="windows", GOARCH="amd64")
        subprocess.run(["go", "build", "-trimpath", "-ldflags", f"-s -w -X main.Version={version}", "-o", str(work / "eam-agent.exe"),
                        "./cmd/eam-agent"], cwd=ROOT / "agent", env=env, check=True)
        shutil.copy2(ROOT / "deploy" / "build" / "eam-agent.wxs", work / "eam-agent.wxs")

        def sign(name: str, desc: str) -> None:
            if not pfx:
                return
            shutil.copy2(pfx, work / "sign.pfx")
            shutil.copy2(pass_file, work / "sign.pass")
            cmd = ["osslsigncode", "sign", "-pkcs12", "sign.pfx", "-readpass", "sign.pass", "-h", "sha256", "-n", desc,
                   "-in", name, "-out", name + ".signed"]
            if timestamp:
                cmd[2:2] = ["-ts", timestamp]
            docker(*cmd, work=work)
            os.replace(work / (name + ".signed"), work / name)
            for f in ("sign.pfx", "sign.pass"):
                (work / f).unlink()

        sign("eam-agent.exe", f"{identity.PRODUCT_NAME} Agent")
        msi = f"eam-agent-{version}.msi"
        docker("wixl", "-a", "x64", "-D", f"Version={msi_version(version)}",
               "-D", f"ProductName={identity.PRODUCT_NAME}",
               "-D", f"ServiceName={identity.WINDOWS_SERVICE_NAME}",
               "-D", f"DirectoryName={identity.WINDOWS_DIRECTORY_NAME}",
               "-o", msi, "eam-agent.wxs", work=work)
        sign(msi, f"{identity.PRODUCT_NAME} Agent installer")
        exe_out, msi_out = out / "eam-agent.exe", out / msi
        shutil.move(work / "eam-agent.exe", exe_out)
        shutil.move(work / msi, msi_out)
    return exe_out, msi_out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", default=str(ROOT / "dist" / "pkg"))
    ap.add_argument("--pfx")
    ap.add_argument("--pass-file")
    ap.add_argument("--timestamp", help="RFC 3161 timestamp server, e.g. http://timestamp.digicert.com (production)")
    a = ap.parse_args()
    if bool(a.pfx) != bool(a.pass_file):
        ap.error("--pfx and --pass-file go together")
    exe, msi = build(a.version, Path(a.out), Path(a.pfx) if a.pfx else None, Path(a.pass_file) if a.pass_file else None, a.timestamp)
    print(exe)
    print(msi)
    return 0


if __name__ == "__main__":
    sys.exit(main())
