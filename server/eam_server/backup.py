"""Encrypted backups of the data directory.

    python -m eam_server backup  --out eam-backup.eamb          (passphrase from EAM_BACKUP_PASSPHRASE or prompt)
    python -m eam_server restore --in eam-backup.eamb [--force]
    python -m eam_server backup  --verify eam-backup.eamb
    python -m eam_server backup  --check-recovery eam-backup.eamb   (offline, temporary restore)

An encrypted recovery bundle contains server data: keys.json (server signing/box keys),
the KEK (unless it comes from EAM_KEK and --no-kek is given), a consistent online copy
of eam.db (still SQLCipher-encrypted), blobs/, optional notification configuration and endpoint TLS files.
Deployment environment and broker configuration are managed separately. The archive is
therefore encrypted with a passphrase:

    file   = MAGIC(8) || salt(16) || argon2id(t, m, p as 3 × be32) || prefix(8) || records
    key    = Argon2id(passphrase, salt, t=3, m=64 MiB, p=4, 32 bytes)
    record = AES-256-GCM(key, prefix || be32(i), tar.gz chunk_i (1 MiB), aad = be64(i) || final)"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import tarfile
import tempfile
import time
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import identity
from .config import NOTIFY_CONFIG_FILENAME, Settings, load_keys, read_kek_source, validate_snapshot_timeout
from .maintenance import LOCK_FILENAMES, SnapshotTimeout, capture, offline, remaining

MAGIC = b"EAMBAK1\x00"
CHUNK = 1 << 20
TAG = 16
ARGON = (3, 64 * 1024, 4)  # time cost, memory KiB, parallelism
MIN_PASSPHRASE = 12
MANIFEST_VERSION = 1
MANIFEST_NAME = "manifest.json"
REQUIRED_FILES = ("keys.json", "eam.db")
OPTIONAL_CONFIG_FILES = ("endpoint.crt", "endpoint.key", NOTIFY_CONFIG_FILENAME)
ARCHIVE_ROOT_FILES = (*REQUIRED_FILES, "kek.key", *OPTIONAL_CONFIG_FILES)
SNAPSHOT_COPY_PAGES = 128
SNAPSHOT_STAGE_PREFIX = ".eam-snapshot-"


class BackupError(Exception):
    pass


def _derive(passphrase: str, salt: bytes, t: int, m: int, p: int) -> bytes:
    return hash_secret_raw(passphrase.encode(), salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)


def _aad(i: int, final: bool) -> bytes:
    return struct.pack(">QB", i, 1 if final else 0)


def _table_counts(conn) -> dict[str, int]:
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    return {name: conn.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
            for name in tables}


def _db_snapshot(settings: Settings, db_key: bytes, dest: Path, deadline: float | None = None) -> dict[str, int]:
    """Online, consistent copy of the SQLCipher database (same key), plus row counts for checking."""
    from .db import _connect
    with closing(_connect(settings.db_path, db_key, readonly=True)) as src, closing(_connect(dest, db_key)) as dst:
        def progress(*_):
            if deadline is not None:
                remaining(deadline)
        src.backup(dst, pages=SNAPSHOT_COPY_PAGES, progress=progress)
        return _table_counts(dst)


def _allowed_archive_name(name: str) -> bool:
    return (name in (*ARCHIVE_ROOT_FILES, MANIFEST_NAME)
            or (name.startswith("blobs/") and bool(name[6:])
                and "/" not in name[6:] and ".." not in name))


def _capture(settings: Settings, db_key: bytes, stage: Path, include_kek: bool, deadline: float) -> tuple[dict, str]:
    """Freeze cooperating file writers first, then SQL writers. No compression here."""
    from .db import _connect
    with capture(settings.data_dir, deadline), closing(_connect(settings.db_path, db_key)) as gate:
        gate.execute(f"PRAGMA busy_timeout={max(1, int(remaining(deadline) * 1000))}")
        try:
            gate.execute("BEGIN IMMEDIATE")
            remaining(deadline)
            snap = stage / "eam.db"
            counts = _db_snapshot(settings, db_key, snap, deadline)
            remaining(deadline)
            manifest = {"format": MANIFEST_VERSION, "created_at": datetime.now(UTC).isoformat(),
                        "snapshot_mode": "coordinated-v1", "tables": counts, "files": ["eam.db"]}
            for name in ("keys.json", *OPTIONAL_CONFIG_FILES):
                source = settings.data_dir / name
                if not source.exists() and name in OPTIONAL_CONFIG_FILES:
                    continue
                if not source.is_file() or source.is_symlink():
                    raise BackupError("snapshot requires regular configuration files")
                shutil.copyfile(source, stage / name)
                os.chmod(stage / name, 0o600)
                manifest["files"].append(name)
                remaining(deadline)
            kek_b64, external_kek = read_kek_source(settings)
            if not external_kek or include_kek:
                (stage / "kek.key").write_text(kek_b64 + "\n")
                os.chmod(stage / "kek.key", 0o600)
                manifest["files"].append("kek.key")
            (stage / "blobs").mkdir(mode=0o700)
            with closing(_connect(snap, db_key, readonly=True)) as frozen:
                for (blob_id,) in frozen.execute("SELECT id FROM blob WHERE deleted_at IS NULL ORDER BY id"):
                    name = f"blobs/{blob_id}"
                    if not isinstance(blob_id, str) or not _allowed_archive_name(name):
                        raise BackupError("snapshot contains an unsupported blob identifier")
                    source = settings.blob_dir / blob_id
                    if not source.is_file() or source.is_symlink():
                        raise BackupError("snapshot is missing an active blob")
                    # Published blob inodes are immutable. Linking is independent of file size
                    # and survives later unlink/replacement. No slow copy fallback on EXDEV.
                    os.link(source, stage / name, follow_symlinks=False)
                    manifest["files"].append(name)
                    remaining(deadline)
            remaining(deadline)
            return manifest, kek_b64
        except Exception as e:
            if time.monotonic() >= deadline:
                raise SnapshotTimeout("snapshot capture timed out") from e
            raise
        finally:
            gate.rollback()


def _pack(stage: Path, manifest: dict, buf) -> None:
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in manifest["files"]:
            info = tar.gettarinfo(str(stage / name), arcname=name)
            # A staged blob is a hard link on disk, but each tar entry is self-contained.
            info.type, info.linkname = tarfile.REGTYPE, ""
            with open(stage / name, "rb") as source:
                tar.addfile(info, source)
        raw = json.dumps(manifest, indent=2).encode()
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size, info.mode = len(raw), 0o600
        tar.addfile(info, io.BytesIO(raw))
    buf.seek(0)


def _encrypt(buf, fileobj, passphrase: str) -> None:
    salt, prefix = os.urandom(16), os.urandom(8)
    aead = AESGCM(_derive(passphrase, salt, *ARGON))
    fileobj.write(MAGIC + salt + struct.pack(">III", *ARGON) + prefix)
    i, chunk = 0, buf.read(CHUNK)
    while True:
        nxt = buf.read(CHUNK)
        final = not nxt
        fileobj.write(aead.encrypt(prefix + struct.pack(">I", i), chunk, _aad(i, final)))
        if final:
            return
        i, chunk = i + 1, nxt


def _validate_output(settings: Settings, out: Path) -> Path:
    out = Path(out)
    target = out.resolve()
    protected = {(settings.data_dir / name).resolve() for name in (*ARCHIVE_ROOT_FILES, *LOCK_FILENAMES)}
    protected.update(Path(str(settings.db_path) + suffix).resolve() for suffix in ("-wal", "-shm"))
    protected.add(settings.db_path.with_suffix(".enc.tmp").resolve())
    if target in protected or target.is_relative_to(settings.blob_dir.resolve()):
        raise BackupError("output must not replace managed database, configuration or blob files")
    return out


def create(settings: Settings, db_key: bytes, out: Path, passphrase: str, include_kek: bool = True,
           *, overwrite: bool = True) -> dict:
    out = _validate_output(settings, out)
    if not overwrite and out.exists():
        raise BackupError("pre-migration backup must use a new output file")
    if len(passphrase) < MIN_PASSPHRASE:
        raise BackupError(f"passphrase must have at least {MIN_PASSPHRASE} characters")
    try:
        timeout = validate_snapshot_timeout(settings.backup_snapshot_timeout_s)
    except (ValueError, TypeError) as e:
        raise BackupError("snapshot timeout must be finite and positive") from e
    if not settings.db_path.is_file():
        raise BackupError("snapshot requires an existing database")
    candidate = None
    try:
        deadline = time.monotonic() + timeout
        # Same filesystem as data/blobs: capture pins immutable inodes, not bulk copies.
        with tempfile.TemporaryDirectory(prefix=SNAPSHOT_STAGE_PREFIX, dir=settings.data_dir) as tmp:
            stage = Path(tmp)
            manifest, captured_kek = _capture(settings, db_key, stage, include_kek, deadline)
            # Both the file gate and SQLite reservation have been released here.
            with tempfile.TemporaryFile() as buf:
                _pack(stage, manifest, buf)
                out = Path(out)
                fd, name = tempfile.mkstemp(prefix=f".{out.name}.", suffix=".part", dir=out.parent)
                candidate = Path(name)
                with os.fdopen(fd, "wb") as f:
                    _encrypt(buf, f, passphrase)
                    f.flush()
                    os.fsync(f.fileno())
            check_recovery(candidate, passphrase, external_kek=captured_kek)
        # Finish staging cleanup before publication; a cleanup error must not replace out.
        if overwrite:
            os.replace(candidate, out)
        else:
            # Candidate and destination share a directory/filesystem. link() publishes
            # atomically without clobbering an existing recovery artifact.
            os.link(candidate, out)
            candidate.unlink()
        candidate = None
    except SnapshotTimeout as e:
        raise BackupError("snapshot capture timed out; previous backup retained") from e
    except BackupError:
        raise
    except Exception as e:
        raise BackupError("snapshot backup failed; previous backup retained") from e
    finally:
        if candidate is not None:
            candidate.unlink(missing_ok=True)
    if "kek.key" not in manifest["files"]:
        manifest["warning"] = "KEK not included: preserve the original KEK separately before restoring"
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
    out = _validate_output(settings, out)
    if "'" in str(out):
        raise BackupError("output path must not contain a single quote")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".part")
    tmp.unlink(missing_ok=True)
    src = _connect(settings.db_path, db_key)
    try:
        src.execute(f"ATTACH DATABASE '{tmp}' AS plain KEY ''")  # empty key = no encryption
        src.execute("SELECT sqlcipher_export('plain')")
        version = src.execute("PRAGMA user_version").fetchone()[0]
        src.execute(f"PRAGMA plain.user_version={version}")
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
    out = folder / ("eam-backup-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f") + ".eamb")
    create(settings, db_key, out, settings.backup_passphrase)
    if settings.backup_plain_db:
        export_plain_db(settings, db_key, Path(settings.backup_plain_db))
    prune(folder, settings.backup_keep)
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
    try:
        for chunk in _records(path, passphrase):
            buf.write(chunk)
        buf.seek(0)
        return tarfile.open(fileobj=buf, mode="r:gz"), buf
    except Exception:
        buf.close()
        raise


def _manifest(tar: tarfile.TarFile) -> dict:
    """Shared, non-writing archive preflight for verification and restoration."""
    members = tar.getmembers()
    names = {m.name for m in members}
    if len(names) != len(members) or MANIFEST_NAME not in names:
        raise BackupError("invalid backup inventory")
    for member in members:
        name = member.name
        allowed = _allowed_archive_name(name)
        if not member.isfile() or not allowed:
            raise BackupError("unexpected entry in backup")
    try:
        manifest = json.loads(tar.extractfile(MANIFEST_NAME).read())
    except (ValueError, UnicodeError) as e:
        raise BackupError("invalid backup manifest") from e
    if (not isinstance(manifest, dict) or type(manifest.get("format")) is not int
            or manifest["format"] != MANIFEST_VERSION or not isinstance(manifest.get("created_at"), str)
            or not isinstance(manifest.get("tables"), dict)):
        raise BackupError("unsupported or invalid backup manifest")
    files = manifest.get("files")
    if (not isinstance(files, list) or not all(isinstance(name, str) for name in files)
            or len(files) != len(set(files))):
        raise BackupError("invalid backup file list")
    if not set(REQUIRED_FILES) <= set(files) or set(files) != names - {MANIFEST_NAME}:
        raise BackupError("backup incomplete or inventory mismatch")
    return manifest


def verify(path: Path, passphrase: str) -> dict:
    tar, buf = _open_tar(path, passphrase)
    with tar, buf:
        return _manifest(tar)


def check_recovery(path: Path, passphrase: str, *, external_kek: str | None = None) -> dict:
    """Check a disposable restore without startup, migrations, delivery or plaintext output.

    An archived KEK takes precedence; an explicitly supplied external KEK is used only
    when the archive excludes it. This proves neither live-snapshot atomicity nor fleet recovery.
    """
    from .blobstore import read_blob
    from .db import _connect

    try:
        with tempfile.TemporaryDirectory(prefix="eam-recovery-") as tmp:
            settings = Settings(data_dir=Path(tmp), mqtt_enabled=False, endpoint_enabled=False,
                                public_ip_detect=False, upnp=False)
            manifest = restore(settings, path, passphrase)
            encoded_kek = settings.kek_path.read_text().strip() if settings.kek_path.exists() else external_kek
            if not encoded_kek:
                raise BackupError("offline recovery requires the separately preserved original KEK")
            keys = load_keys(settings, kek_b64=encoded_kek)
            with closing(_connect(settings.db_path, keys.db_key, readonly=True)) as conn:
                if conn.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise BackupError("offline recovery database integrity check failed")
                if conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise BackupError("offline recovery database reference check failed")
                counts = _table_counts(conn)
                if (any(type(n) is not int or n < 0 for n in manifest["tables"].values())
                        or counts != manifest["tables"]):
                    raise BackupError("offline recovery database counts do not match the archive manifest")
                # No ORM startup or migrations; missing verification columns fail closed.
                rows = conn.execute('SELECT id, size, sha256 FROM blob WHERE deleted_at IS NULL')
                archived = set(manifest["files"])
                blob_count = blob_bytes = 0
                for blob_id, expected_size, expected_sha in rows:
                    if not isinstance(blob_id, str) or f"blobs/{blob_id}" not in archived:
                        raise BackupError("offline recovery is missing an active blob")
                    digest, size = hashlib.sha256(), 0
                    for chunk in read_blob(settings.blob_dir / blob_id, keys.kek, blob_id):
                        digest.update(chunk)
                        size += len(chunk)
                    if type(expected_size) is not int or size != expected_size or digest.hexdigest() != expected_sha:
                        raise BackupError("offline recovery blob metadata does not match its content")
                    blob_count += 1
                    blob_bytes += size
            return {"archive_verified": True, "database_verified": True,
                    "tables_checked": len(counts), "rows_checked": sum(counts.values()),
                    "active_blobs_verified": blob_count, "blob_bytes_verified": blob_bytes}
    except BackupError:
        raise
    except Exception as e:
        # Do not expose file paths, SQL text, identities, blob IDs or cryptographic material.
        raise BackupError("offline recovery could not be verified (key, database, schema or stored file)") from e


def _require_empty(data: Path, force: bool) -> None:
    if data.exists() and not force and (not data.is_dir() or any(p.name not in LOCK_FILENAMES for p in data.iterdir())):
        raise BackupError("restore target already contains data; use an empty directory (stop the server first)")


def restore(settings: Settings, path: Path, passphrase: str, force: bool = False) -> dict:
    data = settings.data_dir
    _require_empty(data, force)
    tar, buf = _open_tar(path, passphrase)
    with tar, buf:
        manifest = _manifest(tar)
        # Restore is an explicit OFFLINE operation, not a timed live snapshot.
        # Recheck after admission to avoid two restore processes both seeing an empty target.
        with offline(data), capture(data, None):
            _require_empty(data, force)
            (data / "blobs").mkdir(exist_ok=True)
            for member in tar.getmembers():
                name = member.name
                if name == MANIFEST_NAME:
                    continue
                target = data / name
                tmp = target.with_name(target.name + ".restore")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(tar.extractfile(member).read())
                os.replace(tmp, target)
            for suffix in ("-wal", "-shm"):
                Path(str(settings.db_path) + suffix).unlink(missing_ok=True)
    return manifest
