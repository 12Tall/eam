"""Business logic, independent of MQTT and HTTP so it can be unit-tested.

Inbound envelopes are turned into DB updates plus a list of `Outgoing` messages
that the MQTT worker seals and publishes."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import time
import uuid
from datetime import UTC, timedelta
from typing import Any, NamedTuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlmodel import Session, col, select

from . import notify
from . import identity
from . import protocol as p
from .config import ServerKeys, Settings
from .models import (OPEN_COMMAND_STATUSES, AuditLog, Blob, Command, Device, DeviceEvent, EnrollToken,
                     InventorySnapshot, RecoveryKey, Rescue, Setting, Transfer, utcnow)

log = logging.getLogger("eam.services")

ROLE_RANK = {"viewer": 0, "operator": 1, "admin": 2}

# action -> minimum role (DESIGN.md §9.1)
ACTION_ROLES: dict[str, str] = {
    "ping": "operator", "inventory.refresh": "operator", "escrow.refresh": "operator",
    "message.show": "operator", "lock.os": "operator", "lock.recovery": "operator", "unlock": "operator",
    "power.shutdown": "operator", "power.reboot": "operator",
    "bitlocker.enable": "admin", "bitlocker.rotate": "admin",
    "wipe.crypto": "admin", "wipe.mdm": "admin", "wipe.selective": "admin",
    "fs.list": "admin", "fs.rescue": "admin", "file.push": "admin", "script.run": "admin", "agent.update": "admin",
    "cancel": "operator",
}
IMPLEMENTED_ACTIONS = ("ping", "inventory.refresh", "escrow.refresh", "message.show", "lock.os", "lock.recovery",
                       "unlock", "power.shutdown", "power.reboot", "bitlocker.enable", "bitlocker.rotate",
                       "fs.list", "fs.rescue", "file.push", "script.run", "agent.update", "cancel",
                       "wipe.crypto", "wipe.mdm", "wipe.selective")
# Actions offered in the generic "Actions" form of the device page (the others have their own forms).
FORM_ACTIONS = ("ping", "inventory.refresh", "escrow.refresh", "message.show", "lock.os", "lock.recovery",
                "unlock", "power.shutdown", "power.reboot", "bitlocker.enable", "bitlocker.rotate", "script.run")
# Actions that change the device: the UI defaults them to dry-run and asks before a real run.
CHANGING_ACTIONS = ("message.show", "lock.os", "lock.recovery", "unlock", "power.shutdown", "power.reboot",
                    "bitlocker.enable", "bitlocker.rotate", "file.push", "script.run", "agent.update",
                    "wipe.crypto", "wipe.mdm", "wipe.selective")
WIPE_ACTIONS = ("wipe.crypto", "wipe.mdm", "wipe.selective")

# One-time wipe confirmation codes (simple OTP delivered to the alert channel). Process-local, short-lived.
_WIPE_OTP: dict[tuple[str, int], tuple[str, float]] = {}
WIPE_OTP_TTL = 600


def issue_wipe_otp(device_id: str, uid: int) -> str:
    code = f"{secrets.randbelow(1_000_000):06d}"
    _WIPE_OTP[(device_id, uid)] = (code, time.time() + WIPE_OTP_TTL)
    return code


def check_wipe_otp(device_id: str, uid: int, code: str) -> bool:
    saved = _WIPE_OTP.get((device_id, uid))
    if not saved or saved[1] < time.time():
        return False
    if secrets.compare_digest(saved[0], (code or "").strip()):
        _WIPE_OTP.pop((device_id, uid), None)
        return True
    return False


def wipe_otp_required(s: Session, settings: Settings) -> bool:
    """A real wipe needs an OTP only when the admin turned it on AND alerts can deliver it."""
    return bool(get_policy(s).get("wipe_require_otp")) and notify.load(settings)["enabled"]
SCRIPT_SHELLS = ("powershell", "cmd")
SCRIPT_MAX = 64 * 1024
RESCUE_TARGETS = ("filekiwi", "server")
ENCRYPTION_METHODS = ("XtsAes256", "XtsAes128", "Aes256", "Aes128")

DEFAULT_POLICY = {"heartbeat_s": 300, "inventory_s": 21600, "offline_lock_days": 0, "location_windows": False,
                  "offline_lock_minutes": 0, "silent_days": 7, "wipe_require_otp": False,
                  "rescue_keep_days": 0, "snapshots_kept": 30}
TAMPER_KINDS = ("agent.tamper.", "agent.uninstalled", "agent.update.rollback", "agent.update_failed", "agent.agent.update_failed")
ALERT_DAYS = 30
SNAPSHOTS_KEPT = 30
CMD_TTL = timedelta(days=30)
CMD_RESEND_AFTER = timedelta(seconds=60)
CMD_MAX_ATTEMPTS = 20


class Outgoing(NamedTuple):
    device_id: str
    kind: str
    body: dict[str, Any]


class TagIndex:
    """Maps rotating per-device topic tags -> (device id, epoch) (PROTOCOL.md §3).

    Tags of epochs [now-30, now+30] are indexed, so a device whose clock is days off (dead CMOS
    battery) is still recognised. Replies go to the epoch the device itself last used; the agent
    corrects its clock from the reply and then rotates to the server's epoch on its own."""

    BACK, AHEAD = 30, 30

    def __init__(self, keys: ServerKeys):
        self.keys = keys
        self._tags: dict[str, tuple[str, int, int]] = {}  # tag -> (device id, epoch, server key generation)
        self._links: dict[tuple[str, int], bytes] = {}
        self._last_epoch: dict[str, int] = {}
        self._epoch = -1
        self._gen = -1

    def link(self, device_id: str, box_pub_b64: str, gen: int | None = None) -> bytes:
        gen = self.keys.gen if gen is None else gen
        k = self._links.get((device_id, gen))
        if k is None:
            k = self._links[(device_id, gen)] = p.link_key(self.keys.by_gen(gen), p.b64d(box_pub_b64))
        return k

    def add(self, device_id: str, box_pub_b64: str, ep: int | None = None, gen: int = 0) -> None:
        """Index the device's tags for its key generation and every newer one (it may switch any time)."""
        ep = p.epoch() if ep is None else ep
        for g in sorted(x for x in self.keys.identities if x >= gen):
            link = self.link(device_id, box_pub_b64, g)
            for e in range(ep - self.BACK, ep + self.AHEAD + 1):
                self._tags[p.tag(link, e)] = (device_id, e, g)

    def rebuild(self, s: Session, now: float | None = None) -> None:
        ep = p.epoch(now)
        self._tags = {}
        for dev_id, box_pub, gen in s.exec(select(Device.id, Device.box_pub, Device.server_gen).where(Device.status != "rejected")).all():
            self.add(dev_id, box_pub, ep, gen or 0)
        self._epoch, self._gen = ep, self.keys.gen

    def refresh(self, s: Session, now: float | None = None) -> None:
        if p.epoch(now) != self._epoch or self.keys.gen != self._gen:
            self.rebuild(s, now)

    def lookup(self, tag: str) -> str | None:
        hit = self._tags.get(tag)
        return hit[0] if hit else None

    def gen_of(self, tag: str) -> int:
        hit = self._tags.get(tag)
        return hit[2] if hit else self.keys.gen

    def resolve(self, tag: str) -> str | None:
        """lookup() and remember which epoch the device is using (for replies)."""
        hit = self._tags.get(tag)
        if hit is None:
            return None
        self._last_epoch[hit[0]] = hit[1]
        return hit[0]

    def note_epoch(self, device_id: str, ep: int) -> None:
        self._last_epoch[device_id] = ep

    def current(self, device_id: str, box_pub_b64: str, now: float | None = None, gen: int | None = None) -> str:
        """Tag to send to: the epoch the device last used (if plausible), else the server's."""
        ep = p.epoch(now)
        last = self._last_epoch.get(device_id)
        if last is not None and abs(last - ep) <= self.AHEAD:
            ep = last
        return p.tag(self.link(device_id, box_pub_b64, gen), ep)


def role_at_least(role: str, needed: str) -> bool:
    return ROLE_RANK.get(role, -1) >= ROLE_RANK[needed]


# ---------------------------------------------------------------- audit / events

def audit(s: Session, actor: str, action: str, target: str = "", detail: Any = "", ip: str = "") -> None:
    if not isinstance(detail, str):
        detail = json.dumps(detail, ensure_ascii=False)
    s.add(AuditLog(actor=actor, action=action, target=target, detail=detail, ip=ip))


def device_event(s: Session, device_id: str, kind: str, detail: Any = "") -> None:
    if not isinstance(detail, str):
        detail = json.dumps(detail, ensure_ascii=False)
    s.add(DeviceEvent(device_id=device_id, kind=kind, detail=detail))


# ---------------------------------------------------------------- policy

def get_policy(s: Session) -> dict[str, Any]:
    row = s.get(Setting, "policy")
    pol = dict(DEFAULT_POLICY)
    if row:
        pol.update(json.loads(row.value))
    return pol


def set_policy(s: Session, pol: dict[str, Any]) -> dict[str, Any]:
    # merge over the stored policy so a partial form (e.g. the Storage card) leaves other keys alone
    p = {**get_policy(s), **{k: v for k, v in pol.items() if v is not None}}
    clean = {
        "heartbeat_s": max(30, int(p.get("heartbeat_s", 300))),
        "inventory_s": max(300, int(p.get("inventory_s", 21600))),
        "offline_lock_days": max(0, int(p.get("offline_lock_days", 0))),
        "location_windows": bool(p.get("location_windows", False)),
        "offline_lock_minutes": max(0, int(p.get("offline_lock_minutes", 0))),  # testing knob, not in the UI
        "silent_days": max(1, int(p.get("silent_days", 7))),  # server-side only: flag devices not seen for N days
        "wipe_require_otp": bool(p.get("wipe_require_otp", False)),  # one-time code (via the alert channel) for real wipes
        "rescue_keep_days": max(0, int(p.get("rescue_keep_days", 0))),  # housekeeping: auto-delete rescues after N days (0 = keep)
        "snapshots_kept": max(5, int(p.get("snapshots_kept", 30))),  # inventory snapshots retained per device
    }
    row = s.get(Setting, "policy") or Setting(key="policy", value="{}")
    row.value = json.dumps(clean)
    s.add(row)
    return clean


# ---------------------------------------------------------------- recovery-key vault

def _aad(device_id: str, protector_id: str) -> bytes:
    return f"eam/rk/v1|{device_id}|{protector_id}".encode()


def seal_secret(kek: bytes, device_id: str, protector_id: str, secret: str) -> tuple[str, str]:
    nonce = os.urandom(12)
    ct = AESGCM(kek).encrypt(nonce, secret.encode(), _aad(device_id, protector_id))
    return p.b64e(nonce), p.b64e(ct)


def open_secret(kek: bytes, rk: RecoveryKey) -> str:
    return AESGCM(kek).decrypt(p.b64d(rk.nonce), p.b64d(rk.ciphertext), _aad(rk.device_id, rk.protector_id)).decode()


# ---------------------------------------------------------------- enrollment tokens

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(s: Session, label: str, actor: str, expires_days: int | None, max_uses: int | None) -> tuple[str, EnrollToken]:
    token = secrets.token_urlsafe(32)
    row = EnrollToken(label=label or "token", token_hash=hash_token(token), token_hint=token[:6], created_by=actor,
                      expires_at=utcnow() + timedelta(days=expires_days) if expires_days else None, max_uses=max_uses)
    s.add(row)
    s.flush()
    audit(s, actor, "token.create", str(row.id), {"label": row.label, "expires_days": expires_days, "max_uses": max_uses})
    return token, row


def agent_config(settings: Settings, keys: ServerKeys, token: str) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "broker_url": settings.agent_broker_url or settings.broker_url,
        "tenant": keys.tenant,
        "server_sign_pub": keys.sign_pub_b64,
        "server_box_pub": keys.box_pub_b64,
        "enroll_token": token,
        "dry_run_only": False,
        "tamper_protection": True,
        "log_level": "info",
    }
    if ca := settings.agent_broker_ca_pem():
        cfg["broker_ca"] = ca
    if settings.agent_broker_auth:
        cfg["broker_auth"] = settings.agent_broker_auth
    return cfg


# ---------------------------------------------------------------- private broker hooks (EMQX HTTP authn/authz)

_TAG_RE = __import__("re").compile(r"[a-z2-7]{24}")


def broker_authenticate(s: Session, settings: Settings, tags: TagIndex, username: str, password: str,
                        clientid: str) -> dict[str, Any]:
    """EMQX HTTP authentication. The server signs in with its broker account (superuser); an agent
    signs in with username = its current topic tag and a password derived from the link key. A tag
    the server does not know yet (enrollment) may connect, but the ACL only lets it enrol."""
    import hmac as _hmac
    if settings.broker_username and username == settings.broker_username:
        ok = _hmac.compare_digest(password.encode(), (settings.broker_password or "").encode())
        return {"result": "allow" if ok else "deny", "is_superuser": ok}
    if not _TAG_RE.fullmatch(username or "") or clientid != "eam-" + username:
        return {"result": "deny"}
    dev_id = tags.lookup(username)
    if dev_id is None:
        return {"result": "allow", "is_superuser": False}  # unknown (enrolling) device: enroll-only ACL
    dev = s.get(Device, dev_id)
    if dev is None or dev.status in ("rejected", "retired"):
        return {"result": "deny"}
    expected = p.mqtt_password(tags.link(dev_id, dev.box_pub, tags.gen_of(username)), username)
    return {"result": "allow" if _hmac.compare_digest(password.encode(), expected.encode()) else "deny", "is_superuser": False}


def broker_authorize(keys: ServerKeys, tags: TagIndex, username: str, topic: str, action: str) -> dict[str, str]:
    """EMQX HTTP authorization for agents (the server account is a superuser and never asks).
    Agents may publish to the enroll topic, publish up/lwt and subscribe down on their own tags;
    a known device also on the neighbouring epochs' tags of the same device."""
    import re as _re
    prefix = p.Topics(keys.tenant).prefix + "/"
    if action == "publish" and topic == prefix + "enroll":
        return {"result": "allow"}
    m = _re.fullmatch(_re.escape(prefix) + r"t/([a-z2-7]{24})/(up|down|lwt)", topic or "")
    if not m or not _TAG_RE.fullmatch(username or ""):
        return {"result": "deny"}
    t, channel = m.groups()
    if (action == "publish" and channel not in ("up", "lwt")) or (action == "subscribe" and channel != "down"):
        return {"result": "deny"}
    if t == username:
        return {"result": "allow"}
    owner = tags.lookup(username)
    return {"result": "allow" if owner is not None and owner == tags.lookup(t) else "deny"}


# ---------------------------------------------------------------- inbound processing

_invalid_token_logged: dict[str, float] = {}


def handle_inbound(s: Session, keys: ServerKeys, topics: p.Topics, tags: TagIndex, topic: str, payload: bytes,
                   now: float | None = None) -> list[Outgoing]:
    """Validate and process one MQTT message. Invalid input is dropped (returns [])."""
    now = now or time.time()
    channel, topic_tag = topics.parse(topic)
    try:
        env = p.Envelope.parse(payload)
    except p.ProtocolError as e:
        log.debug("drop %s: %s", topic, e)
        return []
    if env.dst != p.SERVER_ID:
        return []
    try:
        if channel == "enroll" and env.t == p.T_ENROLL:
            return _handle_enroll(s, keys, tags, env, now)
        # the signed src must equal the topic's tag, and the tag must belong to a known device
        dev_id = tags.resolve(topic_tag) if topic_tag and env.src == topic_tag else None
        if dev_id is None:
            return []
        if channel == "up" and env.t == p.T_MSG:
            return _handle_device_msg(s, keys, dev_id, env, now, tags.gen_of(topic_tag))
        if channel == "lwt" and env.t == p.T_LWT:
            return _handle_lwt(s, dev_id, env)
    except p.ProtocolError as e:
        log.debug("drop %s from %s: %s", env.t, env.src, e)
    return []


def _handle_enroll(s: Session, keys: ServerKeys, tags: TagIndex, env: p.Envelope, now: float) -> list[Outgoing]:
    # Sealed from an ephemeral key: decrypt first, then verify with the long-term key inside.
    if env.src or env.spk:
        raise p.ProtocolError("enroll must be anonymous on the wire")
    gen, plain = None, b""
    for g in sorted(keys.identities, reverse=True):  # agent configs may carry any generation's keys
        try:
            plain, gen = env.open(keys.identities[g], env.ephemeral_pub()), g
            break
        except p.ProtocolError:
            continue
    if gen is None:
        raise p.ProtocolError("enroll: cannot decrypt with any server key")
    kind, body = p.parse_message(plain)
    if kind != "enroll.request":
        raise p.ProtocolError("unexpected kind on enroll channel")
    try:
        peer = p.PeerKeys.from_b64(str(body.get("sign_pub", "")), str(body.get("box_pub", "")))
    except ValueError as e:
        raise p.ProtocolError("bad device keys") from e
    env.verify(peer.sign_pub)
    dev_id = p.device_id(peer.sign_pub)
    dev = s.get(Device, dev_id)
    if dev and (env.seq <= dev.last_seq_in or dev.box_pub != p.b64e(peer.box_pub)):
        raise p.ProtocolError("replay or key mismatch")

    if dev is None:
        tok = s.exec(select(EnrollToken).where(EnrollToken.token_hash == hash_token(str(body.get("token", ""))))).first()
        if tok is None or not tok.usable():
            last = _invalid_token_logged.get(dev_id, 0)
            if now - last > 3600:
                _invalid_token_logged[dev_id] = now
                audit(s, "system", "enroll.invalid_token", dev_id, {"hostname": body.get("hostname", "")})
            return []
        tok.uses += 1
        s.add(tok)
        dev = Device(id=dev_id, sign_pub=p.b64e(peer.sign_pub), box_pub=p.b64e(peer.box_pub), enroll_token_id=tok.id,
                     server_gen=gen)
        audit(s, "system", "enroll.request", dev_id, {"hostname": body.get("hostname", ""), "token": tok.label})
        device_event(s, dev_id, "enroll.request", {"token": tok.label})
        tags.add(dev_id, dev.box_pub, gen=gen)
    tags.note_epoch(dev_id, p.epoch(env.ts))  # reply where this device (maybe with a wrong clock) listens
    dev.last_seq_in = env.seq
    dev.last_seen = utcnow()
    dev.clock_skew_s = int(env.ts - now)
    for f, k in (("hostname", "hostname"), ("serial", "serial"), ("manufacturer", "manufacturer"),
                 ("model", "model"), ("os_name", "os"), ("agent_version", "agent_version")):
        if body.get(k):
            setattr(dev, f, str(body[k])[:200])
    s.add(dev)
    status = {"active": "approved", "lost": "approved"}.get(dev.status, dev.status)
    if status == "retired":
        status = "rejected"
    out = [Outgoing(dev.id, "enroll.status", {"status": status, "message": ""})]
    if status == "approved":
        out += _welcome(s, dev, keys)
    return out


def _welcome(s: Session, dev: Device, keys: ServerKeys) -> list[Outgoing]:
    """Messages sent after approval or on hello: policy (+ this device's uninstall hash), heartbeat,
    and the new server keys if the device still trusts an older generation."""
    pol = {**get_policy(s), "uninstall_hash": uninstall_hash(dev.id, uninstall_code(keys.kek, dev.id))}
    out = [Outgoing(dev.id, "policy", pol), Outgoing(dev.id, "server.heartbeat", server_heartbeat_body(s))]
    if (dev.server_gen or 0) < keys.gen:
        out.append(Outgoing(dev.id, "server.rotate", rotate_body(keys)))
    return out


def rotate_body(keys: ServerKeys) -> dict[str, Any]:
    """Tell a device the new server keys; sealed + signed with the generation the device still trusts."""
    return {"gen": keys.gen, "sign_pub": keys.sign_pub_b64, "box_pub": keys.box_pub_b64}


# ---------------------------------------------------------------- tamper protection

def uninstall_code(kek: bytes, device_id: str) -> str:
    """Per-device code that lets a local admin remove a tamper-protected agent (shown to admins, audited)."""
    import base64
    import hmac as _hmac
    raw = _hmac.new(kek, b"eam/uninstall-code/v1|" + device_id.encode(), hashlib.sha256).digest()[:10]
    code = base64.b32encode(raw).decode()  # 16 chars, A-Z2-7
    return "-".join(code[i:i + 4] for i in range(0, 16, 4))


def normalize_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if "A" <= ch <= "Z" or "2" <= ch <= "7")


def uninstall_hash(device_id: str, code: str) -> str:
    """What the agent stores: SHA-256("eam/uninstall/v1|" + device_id + "|" + code)."""
    return hashlib.sha256(f"{identity.UNINSTALL_HASH_CONTEXT}{device_id}|{normalize_code(code)}".encode()).hexdigest()


def is_tamper(kind: str) -> bool:
    return kind.startswith(TAMPER_KINDS)


def alert(dev: Device, title: str, message: str, priority: str, tag: str) -> None:
    """Best-effort push notification for a high-signal event (notify.py; off by default)."""
    notify.send(title, f"{dev.hostname or dev.id}: {message}", priority=priority, tags=[tag])


def tamper_alerts(s: Session, device_ids: list[str] | None = None) -> dict[str, int]:
    """device id -> number of tamper/rollback events in the last ALERT_DAYS days."""
    since = utcnow() - timedelta(days=ALERT_DAYS)
    stmt = select(DeviceEvent.device_id, DeviceEvent.kind).where(DeviceEvent.ts >= since, col(DeviceEvent.kind).like("agent.%"))
    if device_ids is not None:
        stmt = stmt.where(col(DeviceEvent.device_id).in_(device_ids))
    out: dict[str, int] = {}
    for dev_id, kind in s.exec(stmt).all():
        if is_tamper(kind):
            out[dev_id] = out.get(dev_id, 0) + 1
    return out


def is_silent(dev: Device, silent_days: int) -> bool:
    if dev.status not in ("active", "lost") or dev.last_seen is None:
        return False
    last = dev.last_seen if dev.last_seen.tzinfo else dev.last_seen.replace(tzinfo=UTC)
    return utcnow() - last > timedelta(days=silent_days)


def server_heartbeat_body(s: Session) -> dict[str, Any]:
    """Signed time + the public file endpoint {url, cert_sha256} (only ever sent inside the E2E channel)."""
    from .endpoint import public_endpoint
    return {"server_time": int(time.time()), "endpoint": public_endpoint(s)}


def _handle_device_msg(s: Session, keys: ServerKeys, dev_id: str, env: p.Envelope, now: float, gen: int = 0) -> list[Outgoing]:
    dev = s.get(Device, dev_id)
    if dev is None or dev.status not in ("active", "lost"):
        raise p.ProtocolError("unknown or inactive device")
    env.verify(p.b64d(dev.sign_pub))
    if env.seq <= dev.last_seq_in:
        raise p.ProtocolError("replay")
    if env.exp < now - 86400:  # device clocks may be off; seq is the real replay guard
        raise p.ProtocolError("stale envelope")
    if gen < (dev.server_gen or 0):
        raise p.ProtocolError("message under a server key generation the device has already left")
    kind, body = p.parse_message(env.open(keys.by_gen(gen), p.b64d(dev.box_pub)))
    if gen > (dev.server_gen or 0):
        device_event(s, dev.id, "server_keys.switched", {"from": dev.server_gen, "to": gen})
        audit(s, "system", "device.server_keys", dev.id, {"from": dev.server_gen, "to": gen})
        dev.server_gen = gen
    dev.last_seq_in = env.seq
    dev.last_seen = utcnow()
    dev.clock_skew_s = int(env.ts - now)
    was_online = dev.online
    dev.online = True
    if not was_online:
        device_event(s, dev.id, "online")
        if dev.status == "lost":
            alert(dev, "Lost device online", f"connected{(' from ' + dev.public_ip) if dev.public_ip else ''}", "urgent", "rotating_light")
    out: list[Outgoing] = []

    match kind:
        case "hello":
            dev.agent_version = str(body.get("agent_version", ""))[:50]
            dev.capabilities = json.dumps(body.get("capabilities") or {})
            dev.dry_run_only = bool(body.get("dry_run_only"))
            dev.last_hello_ts = env.ts
            out += _welcome(s, dev, keys)
            for c in open_commands(s, dev.id):  # resend everything unfinished; agent dedups by id
                out.append(Outgoing(dev.id, "cmd", cmd_body(c, keys.kek)))
                mark_sent(c)
                s.add(c)
        case "heartbeat":
            dev.console_user = str(body.get("console_user", ""))[:200]
            if body.get("public_ip"):
                dev.public_ip = str(body["public_ip"])[:64]
        case "inventory":
            _store_inventory(s, dev, body)
        case "escrow":
            out.append(_store_escrow(s, keys, dev, body))
        case "cmd.ack":
            c = s.get(Command, str(body.get("command_id", "")))
            if c and c.device_id == dev.id and c.status in ("queued", "sent"):
                c.status, c.acked_at = "acked", utcnow()
                s.add(c)
        case "cmd.result":
            c = s.get(Command, str(body.get("command_id", "")))
            if c and c.device_id == dev.id and c.status in OPEN_COMMAND_STATUSES:
                c.status = "succeeded" if body.get("ok") else "failed"
                c.finished_at = utcnow()
                body = _after_result(s, keys, dev, c, body)
                c.result = json.dumps(body, ensure_ascii=False)[:256_000]
                s.add(c)
                device_event(s, dev.id, "cmd." + c.status, {"action": c.action, "command_id": c.id})
        case "event":
            code = str(body.get("code", "event"))
            kind = ("agent." + code)[:60]
            device_event(s, dev.id, kind, body)
            if is_tamper(kind):
                audit(s, "device", "device.tamper", dev.id, body)
                alert(dev, "Tamper alert", kind.removeprefix("agent."), "high", "warning")
            elif code == "offline_lock":
                alert(dev, "Device self-locked", "locked itself after being offline too long", "high", "lock")
        case _:
            log.info("unknown kind %s from %s", kind, dev.id)
    s.add(dev)
    return out


def _handle_lwt(s: Session, dev_id: str, env: p.Envelope) -> list[Outgoing]:
    dev = s.get(Device, dev_id)
    if dev is None:
        return []
    env.verify(p.b64d(dev.sign_pub))
    # Wills are sealed at connect time; ignore one older than the current session's hello.
    if env.ts >= dev.last_hello_ts - 60 and dev.online:
        dev.online = False
        s.add(dev)
        device_event(s, dev.id, "offline", "lwt")
    return []


def _store_inventory(s: Session, dev: Device, inv: dict[str, Any]) -> None:
    raw = json.dumps(inv, ensure_ascii=False)
    dev.inventory, dev.inventory_at = raw, utcnow()
    hw, os_, users, net = inv.get("hardware") or {}, inv.get("os") or {}, inv.get("users") or {}, inv.get("network") or {}
    dev.hostname = os_.get("hostname") or dev.hostname
    dev.serial = hw.get("serial") or dev.serial
    dev.manufacturer = hw.get("manufacturer") or dev.manufacturer
    dev.model = hw.get("model") or dev.model
    if os_.get("caption"):
        dev.os_name = " ".join(x for x in (os_.get("caption"), os_.get("display_version"), os_.get("build")) if x)
    dev.console_user = users.get("console_user") or ""
    dev.public_ip = net.get("public_ip") or dev.public_ip
    loc = inv.get("location") or {}
    if loc:
        dev.geo = ", ".join(x for x in (loc.get("city"), loc.get("region"), loc.get("country")) if x)
        dev.geo_lat, dev.geo_lon = loc.get("lat"), loc.get("lon")
    vols = inv.get("bitlocker") or []
    dev.bitlocker_summary = "; ".join(f"{v.get('mount')} {v.get('volume_status')}/{v.get('protection_status')}" for v in vols)
    if inv.get("capabilities"):
        dev.capabilities = json.dumps(inv["capabilities"])
    s.add(InventorySnapshot(device_id=dev.id, data=raw))
    s.flush()
    kept = int(get_policy(s).get("snapshots_kept", SNAPSHOTS_KEPT))
    old = s.exec(select(InventorySnapshot.id).where(InventorySnapshot.device_id == dev.id)
                 .order_by(col(InventorySnapshot.id).desc()).offset(kept)).all()
    for sid in old:
        s.delete(s.get(InventorySnapshot, sid))


def _store_escrow(s: Session, keys: ServerKeys, dev: Device, body: dict[str, Any]) -> Outgoing:
    stored: list[str] = []
    current: set[str] = set()
    for v in body.get("volumes") or []:
        pid, pw, mount = str(v.get("protector_id", "")), str(v.get("recovery_password", "")), str(v.get("mount", ""))
        if not pid or not pw:
            continue
        current.add(pid)
        rk = s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev.id, RecoveryKey.protector_id == pid)).first()
        nonce, ct = seal_secret(keys.kek, dev.id, pid, pw)
        if rk is None:
            rk = RecoveryKey(device_id=dev.id, mount=mount, protector_id=pid, nonce=nonce, ciphertext=ct)
            device_event(s, dev.id, "escrow.new", {"mount": mount, "protector_id": pid})
        else:
            if open_secret(keys.kek, rk) != pw:
                rk.nonce, rk.ciphertext = nonce, ct
            rk.last_seen_at, rk.superseded_at, rk.mount = utcnow(), None, mount
        s.add(rk)
        stored.append(pid)
    # Keys no longer present on the device are kept (history) but flagged superseded.
    for rk in s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev.id, col(RecoveryKey.superseded_at).is_(None))).all():
        if rk.protector_id not in current:
            rk.superseded_at = utcnow()
            s.add(rk)
    audit(s, "system", "escrow.received", dev.id, {"protectors": len(stored)})
    return Outgoing(dev.id, "escrow.ack", {"protector_ids": stored})


# ---------------------------------------------------------------- devices & commands

def approve_device(s: Session, device_id: str, actor: str, ip: str = "", keys: ServerKeys | None = None) -> list[Outgoing]:
    dev = s.get(Device, device_id)
    if dev is None or dev.status not in ("pending", "rejected"):
        return []
    dev.status, dev.approved_at, dev.approved_by = "active", utcnow(), actor
    s.add(dev)
    audit(s, actor, "device.approve", device_id, {"hostname": dev.hostname}, ip)
    device_event(s, device_id, "approved", actor)
    out = [Outgoing(device_id, "enroll.status", {"status": "approved", "message": ""})]
    return out + (_welcome(s, dev, keys) if keys is not None else [])


def reject_device(s: Session, device_id: str, actor: str, ip: str = "") -> list[Outgoing]:
    dev = s.get(Device, device_id)
    if dev is None or dev.status != "pending":
        return []
    dev.status = "rejected"
    s.add(dev)
    audit(s, actor, "device.reject", device_id, {"hostname": dev.hostname}, ip)
    return [Outgoing(device_id, "enroll.status", {"status": "rejected", "message": "rejected by administrator"})]


def set_device_status(s: Session, device_id: str, status: str, actor: str, ip: str = "") -> None:
    dev = s.get(Device, device_id)
    if dev is None or status not in ("active", "lost", "retired") or dev.status in ("pending", "rejected"):
        return
    old, dev.status = dev.status, status
    s.add(dev)
    audit(s, actor, "device.status", device_id, {"from": old, "to": status}, ip)
    device_event(s, device_id, "status", {"from": old, "to": status, "by": actor})


def create_command(s: Session, device_id: str, action: str, params: dict | None, dry_run: bool, actor: str,
                   ip: str = "") -> Command:
    if action not in ACTION_ROLES:
        raise ValueError(f"unknown action {action}")
    c = Command(id=str(uuid.uuid4()), device_id=device_id, action=action, params=json.dumps(params or {}),
                dry_run=dry_run, created_by=actor, expires_at=utcnow() + CMD_TTL)
    s.add(c)
    audit(s, actor, "command.create", device_id, {"action": action, "command_id": c.id, "dry_run": dry_run}, ip)
    return c


def build_params(action: str, form: dict[str, Any]) -> dict[str, Any]:
    """Command params from the web form; only the fields an action understands are kept."""
    text = lambda k, n=500: str(form.get(k) or "").strip()[:n]  # noqa: E731
    flag = lambda k: str(form.get(k, "")).lower() in ("1", "true", "on", "yes")  # noqa: E731
    p: dict[str, Any] = {}
    if action == "message.show":
        p = {"title": text("title", 100), "text": text("text")}
        if not p["text"]:
            raise ValueError("message text is required")
    elif action in ("lock.os", "lock.recovery"):
        if text("text"):
            p["notice"] = text("text")
        if action == "lock.recovery":
            p["reboot"] = flag("reboot")
    elif action == "bitlocker.enable":
        method = text("method", 20) or "XtsAes256"
        if method not in ENCRYPTION_METHODS:
            raise ValueError("unknown encryption method")
        p = {"method": method, "used_space_only": flag("used_space_only")}
    elif action == "script.run":
        shell = text("shell", 20) or "powershell"
        script = str(form.get("script") or "").replace("\r\n", "\n")
        if shell not in SCRIPT_SHELLS:
            raise ValueError("unknown shell")
        if not script.strip():
            raise ValueError("script is empty")
        if len(script.encode()) > SCRIPT_MAX:
            raise ValueError(f"script larger than {SCRIPT_MAX // 1024} KB")
        timeout = int(form.get("timeout_s") or 300)
        p = {"shell": shell, "script": script, "timeout_s": max(10, min(timeout, 3600))}
    elif action == "fs.list":
        p = {"path": text("path", 1000), "offset": max(0, int(form.get("offset") or 0))}
    elif action == "wipe.selective":
        paths = [x.strip() for x in str(form.get("paths") or "").splitlines() if x.strip()]
        if not paths:
            raise ValueError("no paths given")
        p = {"paths": paths[:200], "overwrite": flag("overwrite")}
    elif action == "wipe.crypto":
        p = {"reboot": True}
    elif action == "wipe.mdm":
        p = {"protected": True}
    return p


def confirm_wipe(dev: Device, typed: str, dry_run: bool, params: dict[str, Any]) -> dict[str, Any]:
    """A real wipe needs the device's hostname (or id) typed by the admin; the agent then checks
    params.confirm == its own device id as a second, independent guard."""
    typed = (typed or "").strip()
    ok = bool(typed) and (typed == dev.id or (bool(dev.hostname) and typed.lower() == dev.hostname.lower()))
    if not ok and not dry_run:
        raise ValueError("confirmation does not match the device hostname")
    if ok:
        params["confirm"] = dev.id
    return params


def lost_mode(s: Session, device_id: str, actor: str, dry_run: bool, notice: str = "", ip: str = "") -> list[Command]:
    """Mark LOST and queue lock.os + lock.recovery (BitLocker) or lock.os + shutdown (no BitLocker)."""
    dev = s.get(Device, device_id)
    if dev is None or dev.status not in ("active", "lost"):
        raise ValueError("device not active")
    if not dry_run:
        set_device_status(s, device_id, "lost", actor, ip)
    params = {"notice": notice} if notice else {}
    cmds = [create_command(s, device_id, "lock.os", params, dry_run, actor, ip)]
    if dev.caps().get("bitlocker"):
        cmds.append(create_command(s, device_id, "lock.recovery", {**params, "reboot": True}, dry_run, actor, ip))
    else:
        cmds.append(create_command(s, device_id, "power.shutdown", {}, dry_run, actor, ip))
    audit(s, actor, "device.lost_mode", device_id, {"dry_run": dry_run, "commands": [c.action for c in cmds]}, ip)
    return cmds


def lock_state(commands: list[Command]) -> str:
    """'recovery' / 'os' / '' from the newest succeeded, non-dry-run lock or unlock commands."""
    for c in sorted(commands, key=lambda c: c.created_at, reverse=True):
        if c.status != "succeeded" or c.dry_run or c.result_obj().get("dry_run"):
            continue
        if c.action == "unlock":
            return ""
        if c.action == "lock.recovery":
            return "recovery"
        if c.action == "lock.os":
            return "os"
    return ""


def cancel_command(s: Session, command_id: str, actor: str, ip: str = "") -> bool:
    """Cancel on the server; if the device may already hold the command, also tell the agent to stop it."""
    c = s.get(Command, command_id)
    if c is None or c.status not in OPEN_COMMAND_STATUSES:
        return False
    delivered = c.status in ("sent", "acked")
    c.status, c.finished_at = "cancelled", utcnow()
    s.add(c)
    audit(s, actor, "command.cancel", c.device_id, {"command_id": c.id, "action": c.action}, ip)
    if delivered and c.action != "cancel":
        create_command(s, c.device_id, "cancel", {"command_id": c.id}, False, actor, ip)
    return True


def cmd_body(c: Command, kek: bytes) -> dict[str, Any]:
    params = json.loads(c.params or "{}")
    if params.get("transfer_id"):
        # The bearer token for the file endpoint is derived, never stored, and only travels sealed.
        from .endpoint import transfer_token
        params["token"] = transfer_token(kek, params["transfer_id"])
    return {"command_id": c.id, "action": c.action, "params": params, "dry_run": c.dry_run,
            "expires_at": int(c.expires_at.replace(tzinfo=UTC).timestamp())}


def open_commands(s: Session, device_id: str) -> list[Command]:
    return list(s.exec(select(Command).where(Command.device_id == device_id, col(Command.status).in_(OPEN_COMMAND_STATUSES))
                       .order_by(Command.created_at)).all())


def mark_sent(c: Command) -> None:
    if c.status == "queued":
        c.status = "sent"
    c.sent_at = utcnow()
    c.attempts += 1


def due_commands(s: Session) -> list[Command]:
    """Commands that should be (re)sent now: queued, or sent-but-unacked for > CMD_RESEND_AFTER, on online devices."""
    now = utcnow()
    rows = s.exec(select(Command, Device).join(Device, Device.id == Command.device_id)
                  .where(col(Command.status).in_(("queued", "sent")), Device.online == True,  # noqa: E712
                         col(Device.status).in_(("active", "lost")))).all()
    due = []
    for c, _ in rows:
        if c.status == "queued" or (c.sent_at and now - c.sent_at > CMD_RESEND_AFTER and c.attempts < CMD_MAX_ATTEMPTS):
            due.append(c)
    return due


def expire_and_timeout(s: Session, heartbeat_s: int) -> None:
    now = utcnow()
    for c in s.exec(select(Command).where(col(Command.status).in_(OPEN_COMMAND_STATUSES), Command.expires_at < now)).all():
        c.status, c.finished_at = "expired", now
        s.add(c)
    cutoff = now - timedelta(seconds=heartbeat_s * 3 + 60)
    for d in s.exec(select(Device).where(Device.online == True, Device.last_seen < cutoff)).all():  # noqa: E712
        d.online = False
        s.add(d)
        device_event(s, d.id, "offline", "heartbeat timeout")


def alloc_seq(s: Session, device_id: str) -> int:
    dev = s.get(Device, device_id)
    if dev is None:
        raise KeyError(device_id)
    seq = dev.next_seq_out
    dev.next_seq_out = seq + 1
    s.add(dev)
    return seq


# ---------------------------------------------------------------- phase 3: transfers, files, rescue, erase

def new_transfer(s: Session, device_id: str, direction: str, *, blob_id: str | None = None, max_bytes: int = 0,
                 max_uses: int = 5, ttl: timedelta = CMD_TTL) -> Transfer:
    t = Transfer(id=uuid.uuid4().hex, device_id=device_id, direction=direction, blob_id=blob_id, max_bytes=max_bytes,
                 max_uses=max_uses, expires_at=utcnow() + ttl)
    s.add(t)
    return t


def store_blob(settings: Settings, keys: ServerKeys, s: Session, fileobj, *, kind: str, filename: str, actor: str,
               version: str = "", device_id: str | None = None, max_bytes: int | None = None) -> Blob:
    """Encrypt an uploaded file into data/blobs and register it."""
    from .blobstore import BlobWriter
    from .maintenance import guard_session
    guard_session(s, settings.data_dir)
    max_bytes = max_bytes or settings.max_upload_mb << 20
    blob_id = uuid.uuid4().hex
    w = BlobWriter(settings.blob_dir / blob_id, keys.kek, blob_id)
    try:
        while chunk := fileobj.read(1 << 20):
            if w.size + len(chunk) > max_bytes:
                raise ValueError(f"file larger than {max_bytes >> 20} MB")
            w.write(chunk)
        size, sha = w.close()
    except BaseException:
        w.abort()
        raise
    if size == 0:
        (settings.blob_dir / blob_id).unlink(missing_ok=True)
        raise ValueError("empty file")
    name = os.path.basename(filename.replace("\\", "/"))[:200] or "file"
    b = Blob(id=blob_id, kind=kind, filename=name, size=size, sha256=sha, version=version[:50], device_id=device_id,
             created_by=actor)
    s.add(b)
    audit(s, actor, "blob.upload", blob_id, {"kind": kind, "filename": name, "size": size, "sha256": sha, "version": version})
    return b


_WIN_DEST = r"^[A-Za-z]:\\[^\x00-\x1f<>\"|?*]*$"


def push_file(s: Session, device_id: str, blob: Blob, dest: str, overwrite: bool, dry_run: bool, actor: str,
              ip: str = "") -> Command:
    """dest: absolute path; a trailing backslash means "into this folder" with the uploaded file name."""
    import re
    dest = dest.strip()
    if not re.fullmatch(_WIN_DEST, dest) and not dest.startswith("/"):
        raise ValueError("destination must be an absolute path like C:\\Users\\Public\\file.txt")
    if dest.endswith(("\\", "/")):
        dest += blob.filename
    t = new_transfer(s, device_id, "down", blob_id=blob.id)
    c = create_command(s, device_id, "file.push", {"transfer_id": t.id, "sha256": blob.sha256, "size": blob.size,
                                                   "dest": dest, "overwrite": overwrite, "name": blob.filename},
                       dry_run, actor, ip)
    t.command_id = c.id
    return c


def update_agent(s: Session, device_id: str, build: Blob, dry_run: bool, actor: str, ip: str = "") -> Command:
    if build.kind != "update" or not build.version:
        raise ValueError("not an agent build")
    t = new_transfer(s, device_id, "down", blob_id=build.id)
    c = create_command(s, device_id, "agent.update", {"transfer_id": t.id, "sha256": build.sha256, "size": build.size,
                                                      "version": build.version}, dry_run, actor, ip)
    t.command_id = c.id
    return c


def deploy_build(s: Session, build: Blob, dry_run: bool, actor: str, ip: str = "") -> list[Command]:
    """Queue agent.update for every active/lost device not already on this version."""
    devs = s.exec(select(Device).where(col(Device.status).in_(("active", "lost")), Device.agent_version != build.version)).all()
    cmds = [update_agent(s, d.id, build, dry_run, actor, ip) for d in devs]
    audit(s, actor, "build.deploy", build.id, {"version": build.version, "devices": len(cmds), "dry_run": dry_run}, ip)
    return cmds


def start_rescue(s: Session, settings: Settings, device_id: str, paths: list[str], target: str, dry_run: bool,
                 actor: str, ip: str = "") -> Command:
    paths = [x.strip() for x in paths if x and x.strip()][:200]
    if not paths:
        raise ValueError("select at least one file or folder")
    if target not in RESCUE_TARGETS:
        raise ValueError("unknown rescue target")
    max_bytes = settings.max_upload_mb << 20
    params: dict[str, Any] = {"paths": paths, "target": target, "max_bytes": max_bytes}
    t = None
    if target == "server":
        t = new_transfer(s, device_id, "up", max_bytes=max_bytes + (64 << 20), max_uses=10)
        params["transfer_id"] = t.id
    elif settings.filekiwi_api:
        params["api"] = settings.filekiwi_api
    c = create_command(s, device_id, "fs.rescue", params, dry_run, actor, ip)
    if t is not None:
        t.command_id = c.id
    if not dry_run:
        s.add(Rescue(device_id=device_id, command_id=c.id, target=target, paths=json.dumps(paths, ensure_ascii=False),
                     created_by=actor))
    return c


def _rescue_aad_id(command_id: str) -> str:
    return "rescue:" + command_id


def open_rescue_secret(kek: bytes, r: Rescue) -> dict[str, str]:
    if not r.secret_ct:
        return {}
    pt = AESGCM(kek).decrypt(p.b64d(r.secret_nonce), p.b64d(r.secret_ct), _aad(r.device_id, _rescue_aad_id(r.command_id)))
    return json.loads(pt)


def _after_result(s: Session, keys: ServerKeys, dev: Device, c: Command, body: dict[str, Any]) -> dict[str, Any]:
    """Post-process a command result; secrets (rescue password, link) are moved into a sealed row."""
    data = body.get("data") or {}
    real = body.get("ok") and not body.get("dry_run") and not c.dry_run
    if c.action == "fs.rescue":
        secret = {k: str(data.pop(k)) for k in ("password", "link") if data.get(k)}
        r = s.exec(select(Rescue).where(Rescue.command_id == c.id)).first()
        if r is not None and not body.get("dry_run"):
            if real:
                nonce, ct = seal_secret(keys.kek, dev.id, _rescue_aad_id(c.id), json.dumps(secret))
                r.secret_nonce, r.secret_ct = nonce, ct
                r.files = int(data.get("files") or 0)
                r.size = int(data.get("zip_bytes") or r.size or 0)
                r.sha256 = str(data.get("sha256") or r.sha256)
                if r.target == "filekiwi":
                    r.status = "uploaded"
                    hours = int(data.get("free_download_hours") or 24)
                    r.free_until = utcnow() + timedelta(hours=hours)
                elif r.blob_id:
                    r.status = "uploaded"
                r.completed_at = r.completed_at or utcnow()
            else:
                r.status, r.error = "failed", str(body.get("error") or "")[:500]
            s.add(r)
        if secret:
            data["secret"] = "stored (reveal in the Data tab)"
        body["data"] = data
    elif c.action == "wipe.crypto" and real:
        erased = set(data.get("erased") or [])
        for rk in s.exec(select(RecoveryKey).where(RecoveryKey.device_id == dev.id, col(RecoveryKey.destroyed_at).is_(None))).all():
            if rk.mount in erased:
                # The protector no longer exists on the device; drop our copy too, so an old disk image
                # cannot be opened with escrowed material either.
                rk.destroyed_at, rk.ciphertext, rk.nonce = utcnow(), "", ""
                rk.superseded_at = rk.superseded_at or utcnow()
                s.add(rk)
        device_event(s, dev.id, "wiped", {"method": "crypto", "volumes": sorted(erased)})
        audit(s, "system", "device.wiped", dev.id, {"method": "crypto", "volumes": sorted(erased)})
        alert(dev, "Device wiped", f"crypto-erase complete ({', '.join(sorted(erased))})", "urgent", "fire")
    elif c.action == "wipe.mdm" and real:
        device_event(s, dev.id, "wiped", {"method": "mdm"})
        audit(s, "system", "device.wiped", dev.id, {"method": "mdm"})
        alert(dev, "Device wiped", "factory reset (MDM) started", "urgent", "fire")
    return body
