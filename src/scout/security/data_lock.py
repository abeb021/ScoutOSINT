"""Process-scoped exclusive lock for a Scout data directory.

Only one Scout service/process may own a data directory for mutation, recovery,
or maintenance (encrypt/decrypt/restore/backup).  The lock is an advisory
``flock`` on ``<data_dir>/.scout.lock`` so a crashed process releases it
automatically.  In-process ownership is tracked separately from the OS lock so a
second service in the same process fails just like a second process would.
Maintenance helpers invoked by an already-running service can reuse its lock via
an explicit :meth:`DataDirLock.maintenance` context instead of trying to open a
second conflicting lock.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

_REGISTRY_LOCK = threading.RLock()
_ACTIVE_LOCKS: dict[Path, DataDirLock] = {}
_MAINTENANCE_LOCK: ContextVar[DataDirLock | None] = ContextVar(
    "scout_data_dir_maintenance_lock", default=None
)


class DataDirectoryLockedError(RuntimeError):
    """Raised when another live service owns the data directory lock."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        super().__init__(
            f"Scout data directory is already in use by another running service or "
            f"maintenance process: {self.data_dir}"
        )


class DataDirLock:
    """Non-blocking exclusive flock with reentrant ownership for one instance."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self._lock = threading.RLock()
        self._fd: int | None = None
        self._depth = 0

    @property
    def lock_path(self) -> Path:
        """Return the canonical lock file path without creating the data dir.

        A running service always creates its data directory first, so the lock
        lives inside it.  Restores/encrypts targeting a not-yet-created directory
        place a path-derived sidecar lock in the nearest existing ancestor so
        validation failures never create the target or missing parent dirs.
        """

        if self.data_dir.exists():
            return self.data_dir / ".scout.lock"
        ancestor = self.data_dir.parent
        while not ancestor.exists() and ancestor != ancestor.parent:
            ancestor = ancestor.parent
        digest = hashlib.sha256(str(self.data_dir).encode("utf-8")).hexdigest()[:24]
        return ancestor / f".scout-lock-{digest}"

    @property
    def held(self) -> bool:
        with self._lock:
            return self._fd is not None

    def acquire(self) -> DataDirLock:
        with self._lock:
            if self._depth > 0 and self._fd is not None:
                self._depth += 1
                return self
            with _REGISTRY_LOCK:
                existing = _ACTIVE_LOCKS.get(self.data_dir)
                if existing is not None and existing is not self:
                    raise DataDirectoryLockedError(self.data_dir)
                try:
                    fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
                except OSError as exc:
                    raise DataDirectoryLockedError(self.data_dir) from exc
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise DataDirectoryLockedError(self.data_dir) from exc
                self._fd = fd
                self._depth = 1
                _ACTIVE_LOCKS[self.data_dir] = self
        return self

    def release(self) -> None:
        with self._lock:
            if self._depth <= 0:
                return
            self._depth -= 1
            if self._depth > 0:
                return
            fd = self._fd
            self._fd = None
            with _REGISTRY_LOCK:
                if _ACTIVE_LOCKS.get(self.data_dir) is self:
                    _ACTIVE_LOCKS.pop(self.data_dir, None)
            if fd is None:
                return
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> DataDirLock:
        return self.acquire()

    def __exit__(self, *_: object) -> None:
        self.release()

    @contextmanager
    def maintenance(self) -> Iterator[DataDirLock]:
        """Allow maintenance helpers in this context to reuse the held lock.

        The context does not release the underlying lock; it only marks the
        current execution context as authorized to reuse this exact held lock.
        """

        if not self.held:
            raise DataDirectoryLockedError(self.data_dir)
        token = _MAINTENANCE_LOCK.set(self)
        try:
            yield self
        finally:
            _MAINTENANCE_LOCK.reset(token)


@contextmanager
def data_dir_lock(data_dir: str | Path) -> Iterator[DataDirLock]:
    """Acquire the data-dir lock for a standalone maintenance operation.

    If called from inside ``lock.maintenance()`` for the same held lock, the
    existing lock is reused rather than opening a conflicting second flock.
    """

    resolved = Path(data_dir).expanduser().resolve()
    active = _MAINTENANCE_LOCK.get()
    if active is not None and active.data_dir == resolved and active.held:
        yield active
        return
    lock = DataDirLock(resolved)
    lock.acquire()
    try:
        yield lock
    finally:
        lock.release()


__all__ = [
    "DataDirLock",
    "DataDirectoryLockedError",
    "data_dir_lock",
]
