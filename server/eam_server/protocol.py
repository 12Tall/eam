"""EAM wire protocol v2 (docs/PROTOCOL.md) — must stay byte-compatible with
agent/internal/protocol (Go). Cross-language vectors: testdata/vectors/.

v2 hides metadata: devices are addressed by rotating per-device tags, enrollment is sealed
from an ephemeral key, and boxed content is padded to fixed buckets."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
import zlib
from dataclasses import dataclass
from typing import Any, NamedTuple

from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import Box, PrivateKey, PublicKey
from nacl.signing import SigningKey, VerifyKey

from . import identity

VERSION = 2
SIG_CONTEXT = identity.SIGNING_CONTEXT
MAX_ENVELOPE = 1 << 20
MAX_PLAINTEXT = 8 << 20
COMPRESS_ABOVE = 512
PAD_SMALL, PAD_LARGE = 1024, 65536
FLAG_ZLIB = 0x01
EPOCH_SECONDS = 86400

T_MSG, T_ENROLL, T_LWT = "msg", "enroll", "lwt"
SERVER_ID = "server"


class ProtocolError(Exception):
    pass


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


class PeerKeys(NamedTuple):
    sign_pub: bytes
    box_pub: bytes

    @classmethod
    def from_b64(cls, sign_pub: str, box_pub: str) -> "PeerKeys":
        sp, bp = b64d(sign_pub), b64d(box_pub)
        if len(sp) != 32 or len(bp) != 32:
            raise ProtocolError("bad public key length")
        return cls(sp, bp)


class Identity:
    def __init__(self, sign_seed: bytes, box_priv: bytes):
        if len(sign_seed) != 32 or len(box_priv) != 32:
            raise ValueError("bad key length")
        self.sign_key = SigningKey(sign_seed)
        self.box_key = PrivateKey(box_priv)
        self.pub = PeerKeys(bytes(self.sign_key.verify_key), bytes(self.box_key.public_key))

    @classmethod
    def generate(cls) -> "Identity":
        return cls(os.urandom(32), os.urandom(32))

    @property
    def sign_seed(self) -> bytes:
        return bytes(self.sign_key)

    @property
    def box_priv(self) -> bytes:
        return bytes(self.box_key)


def mqtt_password(link: bytes, tag_: str) -> str:
    """Broker password of an agent on a private broker (agent: protocol.MQTTPassword)."""
    mac = hmac.new(link, (identity.MQTT_AUTH_CONTEXT + tag_).encode(), hashlib.sha256).digest()[:24]
    return base64.urlsafe_b64encode(mac).decode().rstrip("=")


def device_id(sign_pub: bytes) -> str:
    return base64.b32encode(hashlib.sha256(sign_pub).digest()[:15]).decode().lower()


def link_key(ident: Identity, peer_box_pub: bytes) -> bytes:
    """Per-device secret known only to that device and the server (derives topic tags)."""
    shared = Box(ident.box_key, PublicKey(peer_box_pub)).shared_key()
    return hmac.new(shared, identity.LINK_CONTEXT.encode(), hashlib.sha256).digest()


def epoch(now: float | None = None) -> int:
    return int(now if now is not None else time.time()) // EPOCH_SECONDS


def tag(link: bytes, ep: int) -> str:
    mac = hmac.new(link, f"topic|{ep}".encode(), hashlib.sha256).digest()
    return base64.b32encode(mac[:15]).decode().lower()


def _pad_len(n: int) -> int:
    step = PAD_LARGE if n >= PAD_LARGE else PAD_SMALL
    return (n // step + 1) * step


def frame(plaintext: bytes, compress: bool = True) -> bytes:
    """flags(1) || body || 0x80 || 0x00* (ISO/IEC 7816-4 padding to fixed buckets)."""
    flags, body = 0, plaintext
    if compress and len(plaintext) > COMPRESS_ABOVE:
        packed = zlib.compress(plaintext)
        if len(packed) < len(plaintext):
            flags, body = FLAG_ZLIB, packed
    raw = bytes([flags]) + body + b"\x80"
    return raw + b"\x00" * (_pad_len(1 + len(body)) - len(raw))


def unframe(data: bytes) -> bytes:
    stripped = data.rstrip(b"\x00")
    if len(stripped) < 2 or stripped[-1] != 0x80:
        raise ProtocolError("bad padding")
    flags, body = stripped[0], stripped[1:-1]
    if not flags & FLAG_ZLIB:
        return body
    d = zlib.decompressobj()
    try:
        out = d.decompress(body, MAX_PLAINTEXT + 1)
    except zlib.error as e:
        raise ProtocolError("bad compressed body") from e
    if len(out) > MAX_PLAINTEXT or d.unconsumed_tail:
        raise ProtocolError("plaintext too large")
    return out


@dataclass
class Envelope:
    v: int
    t: str
    src: str
    dst: str
    seq: int
    ts: int
    exp: int
    n: str
    c: str
    sig: str
    spk: str = ""
    bpk: str = ""

    def signing_input(self) -> bytes:
        parts = [SIG_CONTEXT, self.t, self.src, self.dst, str(self.seq), str(self.ts), str(self.exp),
                 self.n, self.c, self.spk, self.bpk]
        return "\n".join(parts).encode()

    def to_json(self) -> bytes:
        d: dict[str, Any] = {"v": self.v, "t": self.t, "src": self.src, "dst": self.dst, "seq": self.seq,
                             "ts": self.ts, "exp": self.exp, "n": self.n, "c": self.c}
        if self.spk:
            d["spk"] = self.spk
        if self.bpk:
            d["bpk"] = self.bpk
        d["sig"] = self.sig
        return json.dumps(d, separators=(",", ":")).encode()

    @classmethod
    def parse(cls, data: bytes) -> "Envelope":
        if len(data) > MAX_ENVELOPE:
            raise ProtocolError("envelope too large")
        try:
            d = json.loads(data)
            env = cls(v=int(d["v"]), t=str(d["t"]), src=str(d["src"]), dst=str(d["dst"]), seq=int(d["seq"]),
                      ts=int(d["ts"]), exp=int(d["exp"]), n=str(d["n"]), c=str(d["c"]),
                      sig=str(d["sig"]), spk=str(d.get("spk", "")), bpk=str(d.get("bpk", "")))
        except (ValueError, KeyError, TypeError) as e:
            raise ProtocolError(f"bad envelope: {e}") from e
        if env.v != VERSION:
            raise ProtocolError("unsupported version")
        if env.t not in (T_MSG, T_ENROLL, T_LWT):
            raise ProtocolError(f"unknown type {env.t!r}")
        if env.seq < 0:
            raise ProtocolError("negative seq")
        return env

    def ephemeral_pub(self) -> bytes:
        k = b64d(self.bpk) if self.bpk else b""
        if len(k) != 32:
            raise ProtocolError("bad ephemeral key")
        return k

    def verify(self, sign_pub: bytes) -> None:
        try:
            VerifyKey(sign_pub).verify(self.signing_input(), b64d(self.sig))
        except (BadSignatureError, ValueError) as e:
            raise ProtocolError("bad signature") from e

    def expired(self, now: float | None = None, skew: int = 120) -> bool:
        return self.exp < int(now if now is not None else time.time()) - skew

    def open(self, ident: Identity, sender_box_pub: bytes) -> bytes:
        try:
            nonce = b64d(self.n)
            if len(nonce) != 24:
                raise ProtocolError("bad nonce")
            pt = Box(ident.box_key, PublicKey(sender_box_pub)).decrypt(b64d(self.c), nonce)
        except (CryptoError, ValueError) as e:
            raise ProtocolError("decryption failed") from e
        return unframe(pt)


def seal(ident: Identity, peer: PeerKeys, plaintext: bytes, *, t: str, src: str, dst: str, seq: int,
         now: int | None = None, ttl: int = 600, nonce: bytes | None = None, ephemeral: bytes | None = None,
         compress: bool = True) -> Envelope:
    """Enroll envelopes are boxed from a one-time key (sent as bpk); others from the long-term key."""
    body = frame(plaintext, compress)
    nonce = nonce if nonce is not None else os.urandom(24)
    sender, bpk = ident.box_key, ""
    if t == T_ENROLL:
        sender = PrivateKey(ephemeral if ephemeral is not None else os.urandom(32))
        bpk = b64e(bytes(sender.public_key))
    ct = Box(sender, PublicKey(peer.box_pub)).encrypt(body, nonce).ciphertext
    ts = int(now if now is not None else time.time())
    env = Envelope(v=VERSION, t=t, src=src, dst=dst, seq=seq, ts=ts, exp=ts + ttl, n=b64e(nonce), c=b64e(ct),
                   sig="", bpk=bpk)
    env.sig = b64e(ident.sign_key.sign(env.signing_input()).signature)
    return env


def make_message(kind: str, body: Any) -> bytes:
    return json.dumps({"kind": kind, "id": str(uuid.uuid4()), "body": body}, separators=(",", ":")).encode()


def parse_message(pt: bytes) -> tuple[str, dict]:
    try:
        m = json.loads(pt)
        kind, body = str(m["kind"]), m.get("body") or {}
    except (ValueError, KeyError, TypeError) as e:
        raise ProtocolError("bad plaintext") from e
    if not isinstance(body, dict):
        raise ProtocolError("body must be an object")
    return kind, body


class Topics:
    def __init__(self, tenant: str):
        self.prefix = identity.TOPIC_PREFIX + tenant

    @property
    def enroll(self) -> str:
        return f"{self.prefix}/enroll"

    def up(self, tag: str) -> str:
        return f"{self.prefix}/t/{tag}/up"

    def down(self, tag: str) -> str:
        return f"{self.prefix}/t/{tag}/down"

    def lwt(self, tag: str) -> str:
        return f"{self.prefix}/t/{tag}/lwt"

    @property
    def subscriptions(self) -> list[str]:
        return [self.enroll, f"{self.prefix}/t/+/up", f"{self.prefix}/t/+/lwt"]

    def parse(self, topic: str) -> tuple[str, str | None]:
        """Return (channel, tag) for an inbound topic: ('enroll', None) | ('up', tag) | ('lwt', tag)."""
        if topic == self.enroll:
            return "enroll", None
        rest = topic.removeprefix(self.prefix + "/t/")
        if rest != topic:
            parts = rest.split("/")
            if len(parts) == 2 and parts[1] in ("up", "lwt"):
                return parts[1], parts[0]
        return "unknown", None
