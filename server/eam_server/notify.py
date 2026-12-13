"""Push alerts for high-signal events (lost device online, tamper, self-lock, wipe, agent removed).

One HTTP POST per alert to <server>/<channel> in the ntfy format: subscribe to the channel in the
ntfy app or a browser at https://ntfy.sh/<channel>, or point `server` at your own ntfy instance.

The channel id is a unique random secret generated once (data/notify.json). Anyone who knows it can
read the alerts, so treat it like a password; "Regenerate" makes a new one. Alerts carry a device
hostname and the event only — never recovery keys, passwords or the admin's identity."""

from __future__ import annotations

import json
import logging
import secrets
import threading
from typing import Any

import httpx

from . import identity
from .config import Settings, _write_private

log = logging.getLogger("eam.notify")
DEFAULT_SERVER = "https://ntfy.sh"

_settings: Settings | None = None  # set by the running server; None in tests that do not configure


def configure(settings: Settings | None) -> None:
    global _settings
    _settings = settings


def new_channel() -> str:
    return "eam-" + secrets.token_urlsafe(12)


def _path(settings: Settings):
    return settings.notify_path


def load(settings: Settings) -> dict[str, Any]:
    cfg: dict[str, Any] = {"enabled": False, "server": DEFAULT_SERVER, "channel": ""}
    try:
        cfg.update(json.loads(_path(settings).read_text()))
    except (OSError, ValueError):
        pass
    if not cfg.get("channel"):
        cfg["channel"] = new_channel()
        try:
            save(settings, cfg)
        except OSError:
            pass
    return cfg


def save(settings: Settings, cfg: dict[str, Any]) -> dict[str, Any]:
    clean = {
        "enabled": bool(cfg.get("enabled")),
        "server": (str(cfg.get("server") or DEFAULT_SERVER).strip().rstrip("/"))[:300] or DEFAULT_SERVER,
        "channel": (str(cfg.get("channel") or "").strip())[:120] or new_channel(),
    }
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    _write_private(_path(settings), json.dumps(clean, indent=2).encode())
    return clean


def regenerate(settings: Settings) -> dict[str, Any]:
    return save(settings, {**load(settings), "channel": new_channel()})


def url(cfg: dict[str, Any]) -> str:
    return f"{cfg['server'].rstrip('/')}/{cfg['channel']}"


def _post(target: str, title: str, message: str, priority: str, tags: list[str]) -> tuple[bool, str]:
    try:
        r = httpx.post(target, content=message.encode("utf-8"), timeout=10, headers={
            "Title": title, "Priority": priority, "Tags": ",".join(tags), "User-Agent": identity.HTTP_USER_AGENT})
        return r.status_code // 100 == 2, f"HTTP {r.status_code}"
    except httpx.HTTPError as e:
        return False, type(e).__name__


def send(title: str, message: str, priority: str = "default", tags: list[str] | None = None) -> None:
    """Fire-and-forget alert (no-op if notifications are off, unconfigured, or the data dir is gone)."""
    if _settings is None:
        return
    try:
        cfg = load(_settings)
    except Exception:  # noqa: BLE001 - notifications must never break command handling
        return
    if not cfg.get("enabled") or not cfg.get("channel"):
        return
    target = url(cfg)
    threading.Thread(target=lambda: _post(target, title, message, priority, tags or []), daemon=True).start()


def test(settings: Settings) -> tuple[bool, str]:
    return _post(url(load(settings)), f"{identity.PRODUCT_NAME} test", "Notifications are working.", "default", ["white_check_mark"])
