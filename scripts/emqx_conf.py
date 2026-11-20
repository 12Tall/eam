"""Render deploy/emqx/emqx.conf.template.

    python scripts/emqx_conf.py --hook-url http://eam-server:8080 --secret-file data/broker-hook.secret --out deploy/emqx/emqx.conf
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def render(hook_url: str, secret: str, out: Path) -> Path:
    text = (ROOT / "deploy" / "emqx" / "emqx.conf.template").read_text()
    text = text.replace("__HOOK_URL__", hook_url.rstrip("/")).replace("__HOOK_SECRET__", secret)
    text = text.replace("__COOKIE__", secrets.token_hex(16))
    out.write_text(text)
    out.chmod(0o644)  # read by the emqx user inside the container; the secret only protects the hook URL
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--hook-url", required=True)
    ap.add_argument("--secret-file", required=True, help="created with a random secret if missing")
    ap.add_argument("--out", default=str(ROOT / "deploy" / "emqx" / "emqx.conf"))
    a = ap.parse_args()
    sf = Path(a.secret_file)
    if not sf.exists():
        sf.write_text(secrets.token_urlsafe(32))
        sf.chmod(0o600)
    print(render(a.hook_url, sf.read_text().strip(), Path(a.out)))
