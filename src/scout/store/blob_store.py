"""Content-addressed local blob store for raw evidence snapshots.

Encryption scope note
---------------------
``BlobStore`` accepts an optional passphrase (resolved from the explicit
argument or ``SCOUT_DB_PASSPHRASE``) so callers can construct a store
consistently with :class:`CaseStore`. Evidence blobs are **not** encrypted at
rest: no approved symmetric-encryption library is available in the project
dependencies beyond SQLCipher, which only encrypts SQLite databases. Blob files
are written atomically with 0600 permissions inside the private case directory
and remain plaintext content-addressed sha256 files. Database encryption is
handled by SQLCipher in :mod:`scout.store.case_store`.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import threading
from collections import OrderedDict
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

from .encryption import resolve_passphrase

_CHUNK_SIZE = 1024 * 1024
_VERIFY_CACHE_LIMIT = 512


class BlobStore:
    """Store raw bytes under blobs/sha256/<hash> with atomic writes."""

    def __init__(
        self,
        root: Path,
        passphrase: str | None = None,
        *,
        create: bool = True,
    ) -> None:
        self.root = Path(root)
        self.passphrase = resolve_passphrase(passphrase)
        self.encryption_scope = "none (plaintext blobs under 0600 permissions)"
        self.blobs_dir = self.root / "blobs" / "sha256"
        self._verify_lock = threading.Lock()
        self._verified_signatures: OrderedDict[str, tuple[int, int, int, int]] = OrderedDict()
        if create:
            self.blobs_dir.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes) -> tuple[str, int, str]:
        """Store bytes and return (sha256, size_bytes, blob_ref)."""

        return self.put_stream(data)

    def put_stream(
        self,
        source: BinaryIO | Iterable[bytes] | bytes,
        *,
        chunk_size: int = _CHUNK_SIZE,
        max_bytes: int | None = None,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[str, int, str]:
        """Write a byte stream to a private temp file while hashing, then publish atomically.

        The full payload is never assembled in memory. ``max_bytes``,
        ``expected_size`` and ``expected_sha256`` are validated before the blob
        is moved into its content-addressed location; failed writes remove the
        temporary file.
        """

        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if max_bytes is not None and max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=self.blobs_dir, prefix=".blob-", suffix=".tmp")
        digest = hashlib.sha256()
        total = 0
        try:
            with os.fdopen(fd, "wb") as handle:
                if isinstance(source, (bytes, bytearray, memoryview)):
                    chunks: Iterable[bytes] = (bytes(source),)
                else:
                    read = getattr(source, "read", None)
                    if callable(read):

                        def _read_chunks() -> Iterable[bytes]:
                            while True:
                                chunk = read(chunk_size)
                                if not chunk:
                                    return
                                yield chunk

                        chunks = _read_chunks()
                    else:
                        chunks = source
                for chunk in chunks:
                    if not chunk:
                        continue
                    if not isinstance(chunk, (bytes, bytearray, memoryview)):
                        raise TypeError("blob stream must yield bytes")
                    data_chunk = bytes(chunk)
                    total += len(data_chunk)
                    if max_bytes is not None and total > max_bytes:
                        raise ValueError(f"blob exceeds maximum size of {max_bytes} bytes")
                    digest.update(data_chunk)
                    handle.write(data_chunk)
                handle.flush()
                os.fsync(handle.fileno())
            if expected_size is not None and total != expected_size:
                raise ValueError(f"blob size mismatch: expected {expected_size}, got {total}")
            actual = digest.hexdigest()
            if expected_sha256 is not None and actual != expected_sha256.lower():
                raise ValueError(
                    f"blob digest mismatch: expected {expected_sha256.lower()}, got {actual}"
                )
            target = self._path_for_digest(actual)
            target.parent.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                try:
                    os.chmod(tmp_name, 0o600)
                except OSError:
                    pass
                os.replace(tmp_name, target)
            else:
                os.unlink(tmp_name)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        return actual, total, f"sha256/{actual}"

    def get(self, blob_ref: str) -> bytes:
        digest = self._digest_from_ref(blob_ref)
        path = self._path_for_digest(digest)
        if not path.exists():
            raise FileNotFoundError(f"blob not found: {blob_ref}")
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            with self._verify_lock:
                self._verified_signatures.pop(blob_ref, None)
            raise ValueError(f"blob integrity check failed for {blob_ref}")
        return data

    def verified_path(self, blob_ref: str) -> Path:
        """Return the blob path after streaming integrity verification.

        Hash verification is cached by file stat signature (inode, size, mtime,
        ctime) so repeated raw downloads avoid rehashing unchanged blobs while
        any modification forces a full re-verification before serving.
        """

        digest = self._digest_from_ref(blob_ref)
        path = self._path_for_digest(digest)
        try:
            stat = path.stat()
        except FileNotFoundError:
            with self._verify_lock:
                self._verified_signatures.pop(blob_ref, None)
            raise FileNotFoundError(f"blob not found: {blob_ref}") from None
        signature = (stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        with self._verify_lock:
            cached = self._verified_signatures.get(blob_ref)
            if cached == signature:
                self._verified_signatures.move_to_end(blob_ref)
                return path
        hasher = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(_CHUNK_SIZE)
                    if not chunk:
                        break
                    hasher.update(chunk)
            after = path.stat()
        except FileNotFoundError:
            with self._verify_lock:
                self._verified_signatures.pop(blob_ref, None)
            raise FileNotFoundError(f"blob not found: {blob_ref}") from None
        after_signature = (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        if hasher.hexdigest() != digest or after_signature != signature:
            with self._verify_lock:
                self._verified_signatures.pop(blob_ref, None)
            raise ValueError(f"blob integrity check failed for {blob_ref}")
        with self._verify_lock:
            self._verified_signatures[blob_ref] = signature
            self._verified_signatures.move_to_end(blob_ref)
            while len(self._verified_signatures) > _VERIFY_CACHE_LIMIT:
                self._verified_signatures.popitem(last=False)
        return path

    def read_prefix(self, blob_ref: str, max_bytes: int) -> bytes:
        """Read at most ``max_bytes`` from a blob without full hash verification.

        This is intended for bounded preview/list rendering; integrity-checked
        ``get()`` remains the path for raw downloads, exports, and verification.
        """

        digest = self._digest_from_ref(blob_ref)
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative")
        path = self._path_for_digest(digest)
        try:
            with path.open("rb") as handle:
                return handle.read(max_bytes)
        except FileNotFoundError:
            raise FileNotFoundError(f"blob not found: {blob_ref}") from None

    def path(self, blob_ref: str) -> Path:
        return self._path_for_digest(self._digest_from_ref(blob_ref))

    def exists(self, blob_ref: str) -> bool:
        return self.path(blob_ref).exists()

    def delete(self, blob_ref: str) -> bool:
        """Delete a blob if present; returns True when a file was removed."""

        path = self.path(blob_ref)
        with self._verify_lock:
            self._verified_signatures.pop(blob_ref, None)
        if path.exists():
            path.unlink()
            return True
        return False

    def _digest_from_ref(self, blob_ref: str) -> str:
        prefix = "sha256/"
        if not blob_ref.startswith(prefix):
            raise ValueError(f"unsupported blob_ref: {blob_ref}")
        digest = blob_ref[len(prefix) :]
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"invalid sha256 blob_ref: {blob_ref}")
        return digest

    def _path_for_digest(self, digest: str) -> Path:
        return self.blobs_dir / digest[:2] / digest
