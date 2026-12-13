"""Notification configuration and the separate, non-durable immediate-code/test path.

Ordinary operational alerts use outbox.py. Channel secrets stay only in notify.json,
not in queued content, diagnostics or HTTP client logs. A destination generation
prevents a change away and back from reviving old tasks.
"""

from __future__ import annotations

from contextvars import ContextVar
import hashlib
import json
import logging
import re
import secrets
import threading
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import identity
from .config import Settings, _write_private
from .maintenance import mutation, notification_config_lock
from .notification_policy import HTTP_TIMEOUT_S

DEFAULT_SERVER = "https://ntfy.sh"
DESTINATION_GENERATION_BYTES = 16
_settings: Settings | None = None
_private_http = ContextVar("eam_private_notification_http", default=False)


class _PrivateHTTPLog(logging.Filter):
    def filter(self, record):
        if _private_http.get():
            record.msg, record.args = "notification HTTP exchange (details omitted)", ()
            record.exc_info, record.exc_text = None, None
        return True


# httpx logs full URLs at INFO; httpcore DEBUG traces may contain provider
# headers/exceptions. Filters affect only this context, not unrelated HTTP users.
# Keep the loopback wire-log regression when upgrading the pinned HTTP libraries.
for _logger_name in ("httpx", "httpcore", "httpcore.connection", "httpcore.http11",
                     "httpcore.http2", "httpcore.proxy", "httpcore.socks"):
    logging.getLogger(_logger_name).addFilter(_PrivateHTTPLog())


class NotifyConfigError(ValueError):
    pass


def configure(settings: Settings | None) -> None:
    global _settings
    _settings = settings


def configured() -> Settings | None:
    return _settings


def new_channel() -> str:
    return "eam-" + secrets.token_urlsafe(12)


def _clean(cfg: dict[str, Any]) -> dict[str, Any]:
    server = str(cfg.get("server") or DEFAULT_SERVER).strip().rstrip("/")
    channel = str(cfg.get("channel") or "").strip()
    generation = str(cfg.get("generation") or "")
    try:
        u = urlsplit(server)
        if (len(server) > 300 or u.scheme not in ("https", "http") or not u.hostname
                or u.query or u.fragment
                or any(c.isspace() or ord(c) < 32 for c in server)):
            raise ValueError
        _ = u.port
        if channel and (not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", channel) or channel in (".", "..")):
            raise ValueError
        if generation and not re.fullmatch(rf"[0-9a-f]{{{DESTINATION_GENERATION_BYTES * 2}}}", generation):
            raise ValueError
        if type(cfg.get("enabled", False)) is not bool:
            raise ValueError
    except ValueError:
        raise NotifyConfigError("invalid notification configuration; delivery paused") from None
    return {"enabled": cfg.get("enabled", False), "server": server, "channel": channel, "generation": generation}


def read_config(settings: Settings) -> dict[str, Any]:
    """Read without creating/repairing config; callers coordinate if starting an attempt."""
    try:
        cfg = json.loads(settings.notify_path.read_text())
    except FileNotFoundError:
        return _clean({})  # new installation: disabled, no implicit file write
    except (OSError, ValueError):
        raise NotifyConfigError("notification configuration unavailable; delivery paused") from None
    if (not isinstance(cfg, dict) or not {"enabled", "server", "channel"} <= cfg.keys()
            or not isinstance(cfg["server"], str) or not cfg["server"].strip()
            or not isinstance(cfg["channel"], str) or not cfg["channel"].strip()):
        raise NotifyConfigError("invalid notification configuration; delivery paused")
    return _clean(cfg)


def _save(settings: Settings, cfg: dict[str, Any]) -> dict[str, Any]:
    previous = read_config(settings)
    clean = _clean(cfg)
    if not clean["channel"]:
        clean["channel"] = new_channel()
    changed = (previous["server"], previous["channel"]) != (clean["server"], clean["channel"])
    # Do not let callers preserve an old generation on a real destination change.
    clean["generation"] = secrets.token_hex(DESTINATION_GENERATION_BYTES) if changed else previous["generation"]
    _write_private(settings.notify_path, json.dumps(clean, indent=2).encode())
    return clean


def load(settings: Settings) -> dict[str, Any]:
    with mutation(settings.data_dir), notification_config_lock(settings.data_dir):
        cfg = read_config(settings)
        return cfg if cfg["channel"] else _save(settings, cfg)


def save(settings: Settings, cfg: dict[str, Any]) -> dict[str, Any]:
    with mutation(settings.data_dir), notification_config_lock(settings.data_dir):
        return _save(settings, cfg)


def regenerate(settings: Settings) -> dict[str, Any]:
    with mutation(settings.data_dir), notification_config_lock(settings.data_dir):
        return _save(settings, {**read_config(settings), "channel": new_channel()})


def destination(cfg: dict[str, Any]) -> str:
    """Opaque destination reference; never store URLs or channels in outbox rows."""
    return hashlib.sha256(json.dumps([cfg["server"], cfg["channel"], cfg["generation"]],
                                    separators=(",", ":")).encode()).hexdigest()


def url(cfg: dict[str, Any]) -> str:
    return f"{cfg['server'].rstrip('/')}/{cfg['channel']}"


def _post(target: str, title: str, message: str, priority: str, tags: list[str]) -> tuple[bool, str]:
    token = _private_http.set(True)
    try:
        r = httpx.post(target, content=message.encode("utf-8"), timeout=HTTP_TIMEOUT_S, follow_redirects=False, headers={
            "Title": title, "Priority": priority, "Tags": ",".join(tags), "User-Agent": identity.HTTP_USER_AGENT})
        return r.status_code // 100 == 2, f"HTTP {r.status_code}"
    except httpx.HTTPError as e:
        return False, type(e).__name__
    finally:
        _private_http.reset(token)


def send(title: str, message: str, priority: str = "default", tags: list[str] | None = None) -> None:
    """Immediate ephemeral path only (confirmation codes): no persistence or retries.

    Ordinary events must use transactional outbox.enqueue, not this function.
    This retains the existing confirmation-code behavior, without extending it.
    """
    if _settings is None:
        return
    try:
        cfg = load(_settings)
    except Exception:
        return
    if not cfg["enabled"] or not cfg["channel"]:
        return
    threading.Thread(target=lambda: _post(url(cfg), title, message, priority, tags or []), daemon=True).start()


def test(settings: Settings) -> tuple[bool, str]:
    return _post(url(load(settings)), f"{identity.PRODUCT_NAME} test", "Notifications are working.", "default", ["white_check_mark"])
