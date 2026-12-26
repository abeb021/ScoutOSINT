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
from pathlib import Path

from .encryption import resolve_passphrase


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
        if create:
            self.blobs_dir.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes) -> tuple[str, int, str]:
        """Store bytes and return (sha256, size_bytes, blob_ref)."""

        digest = hashlib.sha256(data).hexdigest()
        target = self._path_for_digest(digest)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            fd, tmp_name = tempfile.mkstemp(dir=target.parent, prefix=".blob-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    os.chmod(tmp_name, 0o600)
                except OSError:
                    pass
                os.replace(tmp_name, target)
            finally:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
        return digest, len(data), f"sha256/{digest}"

    def get(self, blob_ref: str) -> bytes:
        digest = self._digest_from_ref(blob_ref)
        path = self._path_for_digest(digest)
        if not path.exists():
            raise FileNotFoundError(f"blob not found: {blob_ref}")
        data = path.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise ValueError(f"blob integrity check failed for {blob_ref}")
        return data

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
