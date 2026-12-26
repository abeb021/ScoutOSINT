"""Local secret/state file helpers with restrictive atomic writes."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def secure_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically replace ``path`` with ``data`` using private temp permissions.

    The temporary file is created with ``mkstemp`` (already mode 0600 on POSIX),
    explicitly permissioned, fsynced, and atomically renamed into place so the
    target is never world-readable, even briefly, and never exists half-written.
    On failure the temporary file is removed and any existing target is intact.
    """

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    fd_owned = True
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            fd_owned = False
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        try:
            target.chmod(mode)
        except OSError:
            pass
        _fsync_dir(target.parent)
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.exists(temp_name):
            try:
                os.unlink(temp_name)
            except OSError:
                pass


def secure_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically replace ``path`` with UTF-8 ``text`` using private permissions."""

    secure_write_bytes(path, text.encode("utf-8"), mode=mode)


def ensure_private_dir(path: Path, *, mode: int = 0o700) -> Path:
    """Create a directory and tighten its permissions to ``mode``."""

    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    try:
        target.chmod(mode)
    except OSError:
        pass
    return target


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


__all__ = ["ensure_private_dir", "secure_write_bytes", "secure_write_text"]
