"""Encrypted backups of the data directory.

    python -m eam_server backup  --out eam-backup.eamb          (passphrase from EAM_BACKUP_PASSPHRASE or prompt)
    python -m eam_server restore --in eam-backup.eamb [--force]
    python -m eam_server backup  --verify eam-backup.eamb

A backup contains everything needed to take over the fleet: keys.json (server signing/box keys),
the KEK (unless it comes from EAM_KEK and --include-kek is not given), a consistent online copy
of eam.db (still SQLCipher-encrypted), blobs/ and the endpoint certificate. The archive is
therefore encrypted with a passphrase:

    file   = MAGIC(8) || salt(16) || argon2id(t, m, p as 3 × be32) || prefix(8) || records
    key    = Argon2id(passphrase, salt, t=3, m=64 MiB, p=4, 32 bytes)
    record = AES-256-GCM(key, prefix || be32(i), tar.gz chunk_i (1 MiB), aad = be64(i) || final)"""

from __future__ import annotations

import io
import json
import os
import struct
import tarfile
import tempfile
import time
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import identity
from .config import Settings

MAGIC = b"EAMBAK1\x00"
CHUNK = 1 << 20
TAG = 16
ARGON = (3, 64 * 1024, 4)  # time cost, memory KiB, parallelism
MIN_PASSPHRASE = 12


class BackupError(Exception):
    pass


def _derive(passphrase: str, salt: bytes, t: int, m: int, p: int) -> bytes:
    return hash_secret_raw(passphrase.encode(), salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)


def _aad(i: int, final: bool) -> bytes:
    return struct.pack(">QB", i, 1 if final else 0)


def _db_snapshot(settings: Settings, db_key: bytes, dest: Path) -> dict[str, int]:
    """Online, consistent copy of the SQLCipher database (same key), plus row counts for checking."""
    from .db import _connect
    src = _connect(settings.db_path, db_key)
    dst = _connect(dest, db_key)
    try:
        src.backup(dst)
        tables = [r[0] for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {t: dst.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
    finally:
        dst.close()
        src.close()


def create(settings: Settings, db_key: bytes, out: Path, passphrase: str, include_kek: bool = True) -> dict:
    if len(passphrase) < MIN_PASSPHRASE:
        raise BackupError(f"passphrase must have at least {MIN_PASSPHRASE} characters")
    data = settings.data_dir
    with tempfile.TemporaryDirectory(prefix="eam-backup-") as tmp:
        snap = Path(tmp) / "eam.db"
        counts = _db_snapshot(settings, db_key, snap)
        manifest = {"format": 1, "created_at": datetime.now(UTC).isoformat(), "tables": counts, "files": []}
        buf = tempfile.TemporaryFile()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            def add(path: Path, arcname: str) -> None:
                tar.add(str(path), arcname=arcname, recursive=False)
                manifest["files"].append(arcname)
            add(data / "keys.json", "keys.json")
            if settings.kek_path.exists():
                add(settings.kek_path, "kek.key")
            elif include_kek and os.environ.get("EAM_KEK"):
                info = tarfile.TarInfo("kek.key")
                raw = (os.environ["EAM_KEK"].strip() + "\n").encode()
                info.size, info.mode, info.mtime = len(raw), 0o600, int(time.time())
                tar.addfile(info, io.BytesIO(raw))
                manifest["files"].append("kek.key")
            add(snap, "eam.db")
            for name in ("endpoint.crt", "endpoint.key"):
                if (data / name).exists():
                    add(data / name, name)
            if settings.blob_dir.exists():
                for b in sorted(settings.blob_dir.iterdir()):
                    if b.is_file() and not b.name.endswith(".part"):
                        add(b, f"blobs/{b.name}")
            mraw = json.dumps(manifest, indent=2).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mode, info.mtime = len(mraw), 0o600, int(time.time())
            tar.addfile(info, io.BytesIO(mraw))
        buf.seek(0)
        salt, prefix = os.urandom(16), os.urandom(8)
        aead = AESGCM(_derive(passphrase, salt, *ARGON))
        out = Path(out)
        tmp_out = out.with_name(out.name + ".part")
        fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(MAGIC + salt + struct.pack(">III", *ARGON) + prefix)
            i, chunk = 0, buf.read(CHUNK)
            while True:
                nxt = buf.read(CHUNK)
                final = not nxt
                f.write(aead.encrypt(prefix + struct.pack(">I", i), chunk, _aad(i, final)))
                if final:
                    break
                i, chunk = i + 1, nxt
        buf.close()
        os.replace(tmp_out, out)
    if "kek.key" not in manifest["files"]:
        manifest["warning"] = "KEK not included (EAM_KEK is set): keep it with the backup separately"
    return manifest


BACKUP_GLOB = "eam-backup-*.eamb"


def prune(folder: Path, keep: int) -> list[Path]:
    """Delete all but the newest `keep` backups (keep <= 0 keeps them all). Returns the removed files."""
    files = sorted(folder.glob(BACKUP_GLOB))
    removed = files[:-keep] if keep > 0 and len(files) > keep else []
    for f in removed:
        f.unlink(missing_ok=True)
    return removed


def export_plain_db(settings, db_key: bytes, out: Path) -> dict[str, int]:
    """Decrypt the SQLCipher database into a plain, openable SQLite file at `out` (overwritten).

    This is for inspection / reporting (open it in any SQLite tool), NOT disaster recovery: the plain
    file is UNENCRYPTED and holds inventory, audit, geolocation and the recovery-key ciphertext (still
    KEK-sealed, so not the keys themselves). Restoring the fleet needs the encrypted .eamb instead
    (keys.json + KEK + blobs). Returns row counts per table."""
    from .db import _connect
    out = Path(out)
    if "'" in str(out):
        raise BackupError("output path must not contain a single quote")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".part")
    tmp.unlink(missing_ok=True)
    src = _connect(settings.db_path, db_key)
    try:
        src.execute(f"ATTACH DATABASE '{tmp}' AS plain KEY ''")  # empty key = no encryption
        src.execute("SELECT sqlcipher_export('plain')")
        src.execute("DETACH DATABASE plain")
        tables = [r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        counts = {t: src.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables}
    finally:
        src.close()
    os.chmod(tmp, 0o600)
    os.replace(tmp, out)
    return counts


def scheduled(settings, db_key: bytes) -> Path:
    """One scheduled backup into settings.backup_dir, then prune to settings.backup_keep.
    If EAM_BACKUP_PLAIN_DB is set, also refresh a plain (unencrypted) SQLite copy there."""
    folder = Path(settings.backup_dir)
    folder.mkdir(parents=True, exist_ok=True)
    out = folder / ("eam-backup-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + ".eamb")
    create(settings, db_key, out, settings.backup_passphrase)
    prune(folder, settings.backup_keep)
    if settings.backup_plain_db:
        export_plain_db(settings, db_key, Path(settings.backup_plain_db))
    return out


def status(settings) -> dict:
    """What the Settings page shows about scheduled backups."""
    import datetime as _dt
    enabled = bool(settings.backup_dir and settings.backup_passphrase)
    info: dict = {"enabled": enabled and settings.backup_interval_h > 0, "configured": enabled,
                  "dir": settings.backup_dir, "interval_h": settings.backup_interval_h, "keep": settings.backup_keep,
                  "plain_db": settings.backup_plain_db,
                  "ready": enabled and len(settings.backup_passphrase) >= MIN_PASSPHRASE, "files": []}
    folder = Path(settings.backup_dir) if settings.backup_dir else None
    if folder and folder.is_dir():
        for f in sorted(folder.glob(BACKUP_GLOB), reverse=True)[:5]:
            st = f.stat()
            info["files"].append({"name": f.name, "size": st.st_size,
                                  "at": _dt.datetime.fromtimestamp(st.st_mtime, UTC).isoformat()})
    return info


def _records(path: Path, passphrase: str) -> Iterator[bytes]:
    with open(path, "rb") as f:
        head = f.read(len(MAGIC) + 16 + 12 + 8)
        if head[: len(MAGIC)] != MAGIC:
            raise BackupError(f"not an {identity.PRODUCT_NAME} backup")
        salt = head[8:24]
        t, m, p = struct.unpack(">III", head[24:36])
        prefix = head[36:44]
        aead = AESGCM(_derive(passphrase, salt, t, m, p))
        total = os.fstat(f.fileno()).st_size - len(head)
        records = -(-total // (CHUNK + TAG))
        for i in range(records):
            rec = f.read(CHUNK + TAG)
            try:
                yield aead.decrypt(prefix + struct.pack(">I", i), rec, _aad(i, i == records - 1))
            except Exception as e:  # InvalidTag
                raise BackupError("wrong passphrase or damaged backup" if i == 0 else f"backup damaged (record {i})") from e


def _open_tar(path: Path, passphrase: str) -> tuple[tarfile.TarFile, tempfile.SpooledTemporaryFile]:
    buf = tempfile.SpooledTemporaryFile(max_size=64 << 20)
    for chunk in _records(path, passphrase):
        buf.write(chunk)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r:gz"), buf


def verify(path: Path, passphrase: str) -> dict:
    tar, buf = _open_tar(path, passphrase)
    with tar, buf:
        manifest = json.loads(tar.extractfile("manifest.json").read())
        names = set(tar.getnames())
    missing = [f for f in manifest["files"] if f not in names]
    if missing:
        raise BackupError(f"backup incomplete: {missing}")
    return manifest


def restore(settings: Settings, path: Path, passphrase: str, force: bool = False) -> dict:
    data = settings.data_dir
    if (data / "keys.json").exists() and not force:
        raise BackupError(f"{data} already contains keys.json (use --force to overwrite; stop the server first)")
    tar, buf = _open_tar(path, passphrase)
    with tar, buf:
        manifest = json.loads(tar.extractfile("manifest.json").read())
        data.mkdir(parents=True, exist_ok=True)
        (data / "blobs").mkdir(exist_ok=True)
        for member in tar.getmembers():
            name = member.name
            if name == "manifest.json":
                continue
            # only the expected flat layout is accepted (no absolute paths, no "..", no links)
            if not member.isfile() or not (name in ("keys.json", "kek.key", "eam.db", "endpoint.crt", "endpoint.key")
                                           or (name.startswith("blobs/") and "/" not in name[6:] and ".." not in name)):
                raise BackupError(f"unexpected entry in backup: {name!r}")
            target = data / name
            tmp = target.with_name(target.name + ".restore")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(tar.extractfile(member).read())
            os.replace(tmp, target)
        for suffix in ("-wal", "-shm"):
            Path(str(settings.db_path) + suffix).unlink(missing_ok=True)
    return manifest
