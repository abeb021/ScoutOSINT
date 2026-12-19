from __future__ import annotations

from pathlib import Path

import pytest

from scout.store.blob_store import BlobStore


def test_blob_store_put_get_and_dedupe(tmp_path: Path) -> None:
    store = BlobStore(tmp_path)
    digest, size, ref = store.put(b"hello evidence")
    assert len(digest) == 64
    assert size == len(b"hello evidence")
    assert ref == f"sha256/{digest}"
    assert store.exists(ref)
    assert store.get(ref) == b"hello evidence"

    digest2, size2, ref2 = store.put(b"hello evidence")
    assert (digest2, size2, ref2) == (digest, size, ref)
    files = [path for path in (tmp_path / "blobs").rglob("*") if path.is_file()]
    assert len(files) == 1


def test_blob_store_rejects_invalid_ref_and_corruption(tmp_path: Path) -> None:
    store = BlobStore(tmp_path)
    with pytest.raises(ValueError):
        store.get("../etc/passwd")
    with pytest.raises(ValueError):
        store.get("sha256/not-a-hash")

    _, _, ref = store.put(b"tamper me")
    store.path(ref).write_bytes(b"tampered")
    with pytest.raises(ValueError, match="integrity"):
        store.get(ref)
    with pytest.raises(FileNotFoundError):
        store.get("sha256/" + "a" * 64)
