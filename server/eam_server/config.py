"""Settings (environment) and on-disk key material in the data directory."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from .protocol import Identity, b64d, b64e
from .maintenance import mutation
from .notification_policy import NotificationPolicy

NOTIFY_CONFIG_FILENAME = "notify.json"
DEFAULT_SNAPSHOT_TIMEOUT_S = 30.0


def validate_snapshot_timeout(value: float | str) -> float:
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("EAM_BACKUP_SNAPSHOT_TIMEOUT_S must be finite and positive")
    return value


def _snapshot_timeout() -> float:
    return validate_snapshot_timeout(os.environ.get("EAM_BACKUP_SNAPSHOT_TIMEOUT_S") or DEFAULT_SNAPSHOT_TIMEOUT_S)


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("EAM_DATA_DIR", "data")).resolve())
    broker_url: str = field(default_factory=lambda: os.environ.get("EAM_BROKER_URL", "mqtts://broker.emqx.io:8883"))
    broker_username: str | None = field(default_factory=lambda: os.environ.get("EAM_BROKER_USERNAME") or None)
    broker_password: str | None = field(default_factory=lambda: os.environ.get("EAM_BROKER_PASSWORD") or None)
    # Broker URL baked into agent configs (defaults to broker_url; differs if the server reaches the broker internally).
    agent_broker_url: str = field(default_factory=lambda: os.environ.get("EAM_AGENT_BROKER_URL", ""))
    # Private CA (PEM file) for brokers with self-signed certs: trusted by the server, embedded in agent configs.
    broker_ca_file: str = field(default_factory=lambda: os.environ.get("EAM_BROKER_CA", ""))
    agent_broker_ca_file: str = field(default_factory=lambda: os.environ.get("EAM_AGENT_BROKER_CA", ""))
    http_host: str = field(default_factory=lambda: os.environ.get("EAM_HTTP_HOST", "127.0.0.1"))
    http_port: int = field(default_factory=lambda: int(os.environ.get("EAM_HTTP_PORT", "8080")))
    mqtt_enabled: bool = field(default_factory=lambda: os.environ.get("EAM_MQTT_ENABLED", "1") != "0")
    cookie_secure: bool = field(default_factory=lambda: os.environ.get("EAM_COOKIE_SECURE", "0") == "1")
    # Public file endpoint (HTTPS, self-signed + pinned). Listen address inside the server/container;
    # the public host/port that agents use are set in the UI (Settings) or detected.
    endpoint_enabled: bool = field(default_factory=lambda: os.environ.get("EAM_ENDPOINT_ENABLED", "1") != "0")
    endpoint_bind: str = field(default_factory=lambda: os.environ.get("EAM_ENDPOINT_BIND", "0.0.0.0"))
    endpoint_port: int = field(default_factory=lambda: int(os.environ.get("EAM_ENDPOINT_PORT", "8443")))
    public_ip_detect: bool = field(default_factory=lambda: os.environ.get("EAM_PUBLIC_IP_DETECT", "1") != "0")
    upnp: bool = field(default_factory=lambda: os.environ.get("EAM_UPNP", "1") != "0")
    # Upper bound for one push/update upload through the admin UI and one rescue upload from a device.
    max_upload_mb: int = field(default_factory=lambda: int(os.environ.get("EAM_MAX_UPLOAD_MB", "4096")))
    filekiwi_api: str = field(default_factory=lambda: os.environ.get("EAM_FILEKIWI_API", ""))
    # Private broker (deploy/emqx): EMQX asks /mqtt/auth and /mqtt/acl, authenticated with this secret.
    broker_hook_secret: str = field(default_factory=lambda: os.environ.get("EAM_BROKER_HOOK_SECRET", ""))
    agent_broker_auth: str = field(default_factory=lambda: os.environ.get("EAM_AGENT_BROKER_AUTH", ""))  # "eam-hmac"
    # Scheduled encrypted backups (needs EAM_BACKUP_PASSPHRASE). Point EAM_BACKUP_DIR at a volume you
    # copy off-site; keep the passphrase separately with independently controlled access.
    backup_dir: str = field(default_factory=lambda: os.environ.get("EAM_BACKUP_DIR", ""))
    backup_passphrase: str = field(default_factory=lambda: os.environ.get("EAM_BACKUP_PASSPHRASE", ""))
    backup_interval_h: int = field(default_factory=lambda: int(os.environ.get("EAM_BACKUP_INTERVAL_H", "0")))  # 0 = off
    backup_keep: int = field(default_factory=lambda: int(os.environ.get("EAM_BACKUP_KEEP", "7")))
    backup_plain_db: str = field(default_factory=lambda: os.environ.get("EAM_BACKUP_PLAIN_DB", ""))  # also write a plain SQLite copy
    backup_snapshot_timeout_s: float = field(default_factory=_snapshot_timeout)
    notification_policy: NotificationPolicy = field(default_factory=NotificationPolicy.from_env)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "eam.db"

    @property
    def keys_path(self) -> Path:
        return self.data_dir / "keys.json"

    @property
    def kek_path(self) -> Path:
        return self.data_dir / "kek.key"

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def notify_path(self) -> Path:
        return self.data_dir / NOTIFY_CONFIG_FILENAME

    @property
    def endpoint_cert_path(self) -> Path:
        return self.data_dir / "endpoint.crt"

    @property
    def endpoint_key_path(self) -> Path:
        return self.data_dir / "endpoint.key"

    def agent_broker_ca_pem(self) -> str:
        path = self.agent_broker_ca_file or self.broker_ca_file
        return Path(path).read_text() if path else ""

    def broker(self) -> tuple[str, int, bool]:
        u = urlparse(self.broker_url)
        tls = u.scheme in ("mqtts", "ssl", "tls")
        return u.hostname or "localhost", u.port or (8883 if tls else 1883), tls


@dataclass
class ServerKeys:
    tenant: str
    identity: Identity  # current generation: signs/encrypts for migrated devices, goes into new agent configs
    session_secret: str
    kek: bytes
    gen: int = 0
    identities: dict[int, Identity] = field(default_factory=dict)  # every generation still in use

    def __post_init__(self):
        self.identities.setdefault(self.gen, self.identity)

    def by_gen(self, gen: int) -> Identity:
        return self.identities.get(gen, self.identity)

    @property
    def sign_pub_b64(self) -> str:
        return b64e(self.identity.pub.sign_pub)

    @property
    def box_pub_b64(self) -> str:
        return b64e(self.identity.pub.box_pub)

    @property
    def db_key(self) -> bytes:
        """SQLCipher raw key, derived from the KEK (the database is encrypted as a whole)."""
        return hmac.new(self.kek, b"eam/db/v1", hashlib.sha256).digest()


def _write_private(path: Path, data: bytes) -> None:
    with mutation(path.parent):
        fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def init_keys(settings: Settings) -> bool:
    """Create key material as one snapshot-coordinated operation."""
    with mutation(settings.data_dir):
        return _init_keys(settings)


def _init_keys(settings: Settings) -> bool:
    """Create keys.json and kek.key if missing. Returns True if anything was created."""
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    created = False
    if not settings.keys_path.exists():
        ident = Identity.generate()
        doc = {"tenant": secrets.token_hex(16), "sign_seed": b64e(ident.sign_seed), "box_priv": b64e(ident.box_priv),
               "session_secret": secrets.token_urlsafe(32), "created_at": datetime.now(UTC).isoformat()}
        _write_private(settings.keys_path, json.dumps(doc, indent=2).encode())
        created = True
    if not settings.kek_path.exists() and not os.environ.get("EAM_KEK"):
        _write_private(settings.kek_path, base64.b64encode(os.urandom(32)) + b"\n")
        created = True
    return created


def read_kek_source(settings: Settings) -> tuple[str, bool]:
    """Return encoded KEK and whether it is external; shared by runtime and backups."""
    external = os.environ.get("EAM_KEK")
    if external:
        return external.strip(), True
    return settings.kek_path.read_text().strip(), False


def load_keys(settings: Settings, *, kek_b64: str | None = None) -> ServerKeys:
    """Load identities; an explicit KEK is used only by isolated recovery verification."""
    doc = json.loads(settings.keys_path.read_text())
    if kek_b64 is None:
        kek_b64, _ = read_kek_source(settings)
    kek = b64d(kek_b64.strip())
    if len(kek) != 32:
        raise ValueError("KEK must be 32 bytes (base64)")
    idents = {0: Identity(b64d(doc["sign_seed"]), b64d(doc["box_priv"]))}
    for g in doc.get("generations") or []:
        idents[int(g["gen"])] = Identity(b64d(g["sign_seed"]), b64d(g["box_priv"]))
    gen = int(doc.get("current_gen", 0))
    return ServerKeys(tenant=doc["tenant"], identity=idents[gen], session_secret=doc["session_secret"], kek=kek,
                      gen=gen, identities=idents)


def rotate_keys(settings: Settings, keys: ServerKeys | None = None) -> int:
    with mutation(settings.data_dir):
        return _rotate_keys(settings, keys)


def _rotate_keys(settings: Settings, keys: ServerKeys | None = None) -> int:
    """Add a new server key generation and make it current (DESIGN.md §3.3, PROTOCOL.md §6 server.rotate).
    Old generations stay so devices that have not switched yet can still talk to the server and be
    told the new keys. Updates `keys` in place when given (running server)."""
    doc = json.loads(settings.keys_path.read_text())
    gens = doc.setdefault("generations", [])
    new_gen = max([0] + [int(g["gen"]) for g in gens]) + 1
    ident = Identity.generate()
    gens.append({"gen": new_gen, "sign_seed": b64e(ident.sign_seed), "box_priv": b64e(ident.box_priv),
                 "created_at": datetime.now(UTC).isoformat()})
    doc["current_gen"] = new_gen
    _write_private(settings.keys_path, json.dumps(doc, indent=2).encode())
    if keys is not None:
        keys.identities[new_gen] = ident
        keys.identity, keys.gen = ident, new_gen
    return new_gen
