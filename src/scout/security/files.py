"""Local secret/state file helpers with restrictive atomic writes."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path


def secure_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    """Atomically replace ``path`` with ``text`` using private temp-file permissions.

    The temporary file is created with ``mkstemp`` (already mode 0600 on POSIX),
    explicitly permissioned, fsynced, and atomically renamed into place so the
    target is never world-readable, even briefly, and never exists half-written.
    """

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        try:
            target.chmod(mode)
        except OSError:
            pass
        _fsync_dir(target.parent)
    finally:
        if os.path.exists(temp_name):
            try:
                os.unlink(temp_name)
            except OSError:
                pass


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


__all__ = ["ensure_private_dir", "secure_write_text"]
