"""Files at rest (pushed files, agent builds, rescued zips), encrypted with a per-blob key.

Format of data/blobs/<id>:
    MAGIC (6) || nonce prefix (8) || record_0 || record_1 || ... || record_n
    record_i = AES-256-GCM(key, nonce = prefix || be32(i), plaintext chunk_i, aad = id || be64(i) || final)

Every chunk is CHUNK bytes except the last (which may be empty); the final flag in the AAD stops
truncation and reordering. key = HMAC-SHA256(KEK, "eam/blob/v1|" + id)."""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from collections.abc import Iterator
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .maintenance import mutation

MAGIC = b"EAMB1\x00"
CHUNK = 1 << 20
TAG = 16
HEADER = len(MAGIC) + 8


class BlobError(Exception):
    pass


def blob_key(kek: bytes, blob_id: str) -> bytes:
    return hmac.new(kek, b"eam/blob/v1|" + blob_id.encode(), hashlib.sha256).digest()


def _aad(blob_id: str, i: int, final: bool) -> bytes:
    return blob_id.encode() + struct.pack(">QB", i, 1 if final else 0)


class BlobWriter:
    """Streaming writer. Call write() any number of times, then close() -> (size, sha256 hex).
    Writes to <path>.part and renames on close; abort() removes the partial file."""

    def __init__(self, path: Path, kek: bytes, blob_id: str):
        self.path, self.blob_id = Path(path), blob_id
        self.tmp = self.path.with_name(self.path.name + ".part")
        self.aead = AESGCM(blob_key(kek, blob_id))
        self.prefix = os.urandom(8)
        self.buf = bytearray()
        self.i = 0
        self.size = 0
        self.sha = hashlib.sha256()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.f = os.fdopen(fd, "wb")
        self.f.write(MAGIC + self.prefix)

    def _emit(self, chunk: bytes, final: bool) -> None:
        nonce = self.prefix + struct.pack(">I", self.i)
        self.f.write(self.aead.encrypt(nonce, chunk, _aad(self.blob_id, self.i, final)))
        self.i += 1

    def write(self, data: bytes) -> None:
        self.size += len(data)
        self.sha.update(data)
        self.buf += data
        # keep at least one byte buffered so the last record is known to be final at close()
        while len(self.buf) > CHUNK:
            self._emit(bytes(self.buf[:CHUNK]), False)
            del self.buf[:CHUNK]

    def close(self) -> tuple[int, str]:
        self._emit(bytes(self.buf), True)
        self.buf.clear()
        self.f.flush()
        os.fsync(self.f.fileno())
        self.f.close()
        # Published blob inodes are immutable. Snapshot hard links may outlive deletion.
        with mutation(self.path.parent.parent, wait=False):
            os.replace(self.tmp, self.path)
        return self.size, self.sha.hexdigest()

    def abort(self) -> None:
        try:
            self.f.close()
        finally:
            self.tmp.unlink(missing_ok=True)


def plaintext_size(path: Path) -> int:
    total = Path(path).stat().st_size - HEADER
    records = max(1, -(-total // (CHUNK + TAG)))
    return total - records * TAG


def read_blob(path: Path, kek: bytes, blob_id: str) -> Iterator[bytes]:
    """Yield decrypted chunks; raises BlobError on any tampering or truncation."""
    path = Path(path)
    aead = AESGCM(blob_key(kek, blob_id))
    total = path.stat().st_size - HEADER
    if total < TAG:
        raise BlobError("blob too short")
    records = -(-total // (CHUNK + TAG))
    with open(path, "rb") as f:
        head = f.read(HEADER)
        if head[: len(MAGIC)] != MAGIC:
            raise BlobError("not a blob")
        prefix = head[len(MAGIC):]
        for i in range(records):
            rec = f.read(CHUNK + TAG)
            final = i == records - 1
            try:
                yield aead.decrypt(prefix + struct.pack(">I", i), rec, _aad(blob_id, i, final))
            except Exception as e:  # InvalidTag
                raise BlobError(f"blob {blob_id} record {i} failed authentication") from e


def write_bytes(path: Path, kek: bytes, blob_id: str, data: bytes) -> tuple[int, str]:
    w = BlobWriter(path, kek, blob_id)
    try:
        w.write(data)
        return w.close()
    except BaseException:
        w.abort()
        raise
