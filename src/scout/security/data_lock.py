"""Process-scoped exclusive lock anchored to a Scout data directory.

Only one Scout service/process may own a data directory for mutation, recovery,
or maintenance (encrypt/decrypt/restore/backup).  The lock is an advisory
exclusive ``flock`` on ``<data_dir>/.scout-lock`` (mode ``0600``), opened
relative to a no-follow directory descriptor with ``O_CLOEXEC``/``O_NOFOLLOW``
so it follows the actual directory inode across ``TMPDIR`` changes, private
``/tmp`` mount namespaces, bind mounts, and path aliases.

When the target data directory does not exist yet, the lock is held on a
pre-creation lock file in a stable existing ancestor directory: the highest
existing same-filesystem ancestor writable and searchable by the current user.
Ownership is intentionally not part of anchor selection because preferring a
newly created user-owned descendant below a higher root-owned writable
ancestor (for example ``/tmp``) would move the pre-creation lock as parents
appear.  Newly created intermediate parent directories therefore cannot move
the lock or split ownership between processes targeting the same path.  Once
the data directory is created the caller performs a gap-free :meth:`handoff`:
acquire the in-directory lock while still holding the ancestor lock, then
release the ancestor lock.  Every acquirer also probes all ancestor
pre-creation locks before and after acquiring, so a directory created
externally (without a caller handoff) or a split ancestor cannot be claimed by
a second process while the original owner still holds its ancestor lock.
Validation/preflight never creates the target.

In-process ownership is tracked separately from the OS lock so a second service
in the same process fails just like a second process would.  Maintenance helpers
invoked by an already-running service can reuse its lock via an explicit
:meth:`DataDirLock.maintenance` context instead of trying to open a second
conflicting lock.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import stat
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

_LOCK_NAME = ".scout-lock"
_PRELOCK_PREFIX = ".scout-lock-pre-"
_MAX_LOCK_OPEN_ATTEMPTS = 8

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


def _path_state(path: Path) -> str:
    """Classify ``path`` without following a final symlink."""

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "other"
    if stat.S_ISLNK(info.st_mode):
        return "other"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    return "other"


def _ancestor_dirs(path: Path) -> list[Path]:
    """Return ancestors from the immediate parent up to the filesystem root."""

    ancestors: list[Path] = []
    current = path.parent
    while True:
        ancestors.append(current)
        parent = current.parent
        if parent == current:
            break
        current = parent
    return ancestors


def _nearest_existing_ancestor(path: Path) -> Path:
    current = path.parent
    while not current.exists():
        parent = current.parent
        if parent == current:
            raise FileNotFoundError(errno.ENOENT, "no existing ancestor directory", str(path))
        current = parent
    return current


def _precreation_anchor(path: Path) -> Path:
    """Return a stable existing ancestor for the pre-creation lock.

    Walk upward from the nearest existing ancestor within the same filesystem
    and choose the highest directory writable and searchable by the current
    user (falling back to the nearest existing ancestor when none is
    writable).  Ownership is deliberately ignored: descendants created below a
    higher root-owned writable ancestor such as ``/tmp`` must not move the
    anchor.  Creating intermediate directories below the returned anchor
    therefore does not change this choice, so all processes targeting the same
    path resolve to the same pre-creation lock file regardless of when parents
    are created.
    """

    nearest = _nearest_existing_ancestor(path)
    try:
        nearest_info = os.lstat(nearest)
    except OSError:
        return nearest
    if not stat.S_ISDIR(nearest_info.st_mode):
        return nearest
    highest_writable: Path | None = None
    current = nearest
    while True:
        try:
            info = os.lstat(current)
        except OSError:
            break
        if not stat.S_ISDIR(info.st_mode) or info.st_dev != nearest_info.st_dev:
            break
        if os.access(current, os.W_OK | os.X_OK):
            highest_writable = current
        parent = current.parent
        if parent == current:
            break
        current = parent
    if highest_writable is not None:
        return highest_writable
    return nearest


def _prelock_name(target: Path, ancestor: Path) -> str:
    rel = target.relative_to(ancestor).as_posix()
    digest = hashlib.sha256(rel.encode("utf-8")).hexdigest()
    return f"{_PRELOCK_PREFIX}{digest}"


def _open_dir_nofollow(path: Path) -> int:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    return os.open(path, flags)


def _verify_lock_file(fd: int) -> os.stat_result:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
        raise OSError(errno.EACCES, "unsafe Scout data lock file")
    os.fchmod(fd, 0o600)
    return info


def _flock_exclusive(fd: int) -> None:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_and_close(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _cleanup_prelock(fd: int, path: Path | None) -> None:
    """Unlink a pre-creation lock while still holding its flock, then close."""

    if path is not None:
        try:
            fd_info = os.fstat(fd)
            path_info = path.lstat()
            if (
                stat.S_ISREG(path_info.st_mode)
                and path_info.st_dev == fd_info.st_dev
                and path_info.st_ino == fd_info.st_ino
            ):
                os.unlink(path)
        except OSError:
            pass
    _unlock_and_close(fd)


def _paths_same_target(first: Path, second: Path) -> bool:
    if first == second:
        return True
    try:
        first_info = first.stat()
        second_info = second.stat()
    except OSError:
        return False
    return (first_info.st_dev, first_info.st_ino) == (second_info.st_dev, second_info.st_ino)


class DataDirLock:
    """Non-blocking exclusive flock with reentrant ownership for one instance."""

    def __init__(self, data_dir: str | Path) -> None:
        self.data_dir = Path(data_dir).expanduser().resolve()
        self._lock = threading.RLock()
        self._fd: int | None = None
        self._depth = 0
        self._in_dir = False
        self._prelock_path: Path | None = None

    @property
    def lock_path(self) -> Path:
        """Return the deterministic in-directory lock-file path.

        Before the target directory exists the lock is held on an ancestor
        pre-creation lock and handed off to this path before release.
        """

        return self.data_dir / _LOCK_NAME

    @property
    def held(self) -> bool:
        with self._lock:
            return self._fd is not None

    @property
    def anchored_in_data_dir(self) -> bool:
        """Whether the currently held OS lock is on the in-directory lock file."""

        with self._lock:
            return self._fd is not None and self._in_dir

    def _open_in_dir_lock(self, target: Path) -> int:
        dir_fd = _open_dir_nofollow(target)
        try:
            dir_info = os.fstat(dir_fd)
            if not stat.S_ISDIR(dir_info.st_mode):
                raise OSError(errno.ENOTDIR, "Scout data directory is not a directory", str(target))
            flags = (
                os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            )
            fd = os.open(_LOCK_NAME, flags, 0o600, dir_fd=dir_fd)
            try:
                info = _verify_lock_file(fd)
                _flock_exclusive(fd)
                try:
                    path_info = os.lstat(target)
                except OSError as exc:
                    raise OSError(
                        errno.ESTALE, "Scout data directory changed during locking"
                    ) from exc
                if (path_info.st_dev, path_info.st_ino) != (
                    dir_info.st_dev,
                    dir_info.st_ino,
                ):
                    raise OSError(errno.ESTALE, "Scout data directory changed during locking")
                try:
                    link_info = os.stat(
                        _LOCK_NAME,
                        dir_fd=dir_fd,
                        follow_symlinks=False,
                    )
                except OSError as exc:
                    raise OSError(
                        errno.ESTALE, "Scout data lock file changed during locking"
                    ) from exc
                if not stat.S_ISREG(link_info.st_mode) or (link_info.st_dev, link_info.st_ino) != (
                    info.st_dev,
                    info.st_ino,
                ):
                    raise OSError(errno.ESTALE, "Scout data lock file changed during locking")
                return fd
            except BaseException:
                _unlock_and_close(fd)
                raise
        finally:
            try:
                os.close(dir_fd)
            except OSError:
                pass

    def _check_foreign_prelocks(self, target: Path, *, ignore: Path | None = None) -> None:
        """Refuse if a pre-creation owner still holds an ancestor lock."""

        for ancestor in _ancestor_dirs(target):
            prelock_path = ancestor / _prelock_name(target, ancestor)
            if ignore is not None and prelock_path == ignore:
                continue
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(prelock_path, flags)
            except FileNotFoundError:
                continue
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.EACCES, errno.EPERM}:
                    raise DataDirectoryLockedError(target) from exc
                continue
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                    raise DataDirectoryLockedError(target)
                try:
                    _flock_exclusive(fd)
                except OSError as exc:
                    raise DataDirectoryLockedError(target) from exc
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _lock_existing_dir(self, target: Path) -> int:
        self._check_foreign_prelocks(target)
        for _attempt in range(_MAX_LOCK_OPEN_ATTEMPTS):
            try:
                fd = self._open_in_dir_lock(target)
            except OSError as exc:
                raise DataDirectoryLockedError(target) from exc
            try:
                # Re-check after locking: a pre-creation owner may have taken an
                # ancestor lock just before the target became visible.
                self._check_foreign_prelocks(target)
            except BaseException:
                _unlock_and_close(fd)
                raise
            return fd
        raise DataDirectoryLockedError(target)

    def _acquire_prelock(self, target: Path) -> tuple[int, Path]:
        try:
            ancestor = _precreation_anchor(target)
            ancestor_fd = _open_dir_nofollow(ancestor)
        except OSError as exc:
            raise DataDirectoryLockedError(target) from exc
        try:
            ancestor_info = os.fstat(ancestor_fd)
            if not stat.S_ISDIR(ancestor_info.st_mode):
                raise OSError(errno.ENOTDIR, "ancestor is not a directory", str(ancestor))
            name = _prelock_name(target, ancestor)
            prelock_path = ancestor / name
            flags = (
                os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            )
            for _attempt in range(_MAX_LOCK_OPEN_ATTEMPTS):
                try:
                    fd = os.open(name, flags, 0o600, dir_fd=ancestor_fd)
                except OSError as exc:
                    raise DataDirectoryLockedError(target) from exc
                try:
                    info = _verify_lock_file(fd)
                    _flock_exclusive(fd)
                    try:
                        path_info = os.stat(
                            name,
                            dir_fd=ancestor_fd,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        _unlock_and_close(fd)
                        continue
                    except OSError as exc:
                        raise OSError(
                            errno.ESTALE, "Scout pre-creation lock changed during locking"
                        ) from exc
                    if not stat.S_ISREG(path_info.st_mode) or (
                        path_info.st_dev,
                        path_info.st_ino,
                    ) != (info.st_dev, info.st_ino):
                        _unlock_and_close(fd)
                        continue
                except BaseException:
                    _unlock_and_close(fd)
                    raise
                try:
                    # Re-check every ancestor after locking.  This closes any
                    # split-anchor window (including a parent that appeared
                    # between ancestor resolution and lock acquisition).
                    self._check_foreign_prelocks(target, ignore=prelock_path)
                except BaseException:
                    _cleanup_prelock(fd, prelock_path)
                    raise
                return fd, prelock_path
            raise DataDirectoryLockedError(target)
        except OSError as exc:
            raise DataDirectoryLockedError(target) from exc
        finally:
            try:
                os.close(ancestor_fd)
            except OSError:
                pass

    def _acquire_os_lock(self) -> tuple[int, bool, Path | None]:
        target = self.data_dir
        for _attempt in range(_MAX_LOCK_OPEN_ATTEMPTS):
            state = _path_state(target)
            if state == "dir":
                return self._lock_existing_dir(target), True, None
            if state != "missing":
                raise DataDirectoryLockedError(target)
            prelock_fd, prelock_path = self._acquire_prelock(target)
            state = _path_state(target)
            if state == "missing":
                return prelock_fd, False, prelock_path
            if state == "dir":
                try:
                    in_dir_fd = self._open_in_dir_lock(target)
                except OSError as exc:
                    _cleanup_prelock(prelock_fd, prelock_path)
                    raise DataDirectoryLockedError(target) from exc
                try:
                    self._check_foreign_prelocks(target, ignore=prelock_path)
                except BaseException:
                    _unlock_and_close(in_dir_fd)
                    _cleanup_prelock(prelock_fd, prelock_path)
                    raise
                # Acquire the in-directory lock before releasing the ancestor
                # lock so no second process can observe a gap.
                _cleanup_prelock(prelock_fd, prelock_path)
                return in_dir_fd, True, None
            _cleanup_prelock(prelock_fd, prelock_path)
            raise DataDirectoryLockedError(target)
        raise DataDirectoryLockedError(target)

    def acquire(self) -> DataDirLock:
        with self._lock:
            if self._depth > 0 and self._fd is not None:
                self._depth += 1
                return self
            with _REGISTRY_LOCK:
                existing = _ACTIVE_LOCKS.get(self.data_dir)
                if existing is not None and existing is not self:
                    raise DataDirectoryLockedError(self.data_dir)
                fd, in_dir, prelock_path = self._acquire_os_lock()
                self._fd = fd
                self._in_dir = in_dir
                self._prelock_path = prelock_path
                self._depth = 1
                _ACTIVE_LOCKS[self.data_dir] = self
        return self

    def handoff(self) -> DataDirLock:
        """Move a pre-creation ancestor lock to ``<data_dir>/.scout-lock``.

        The in-directory lock is acquired while the ancestor lock is still held,
        then the ancestor lock is released, so there is no interval in which
        another process can acquire either lock.  A no-op if the directory does
        not exist yet or the lock is already anchored in-directory.
        """

        with self._lock:
            if self._depth <= 0 or self._fd is None or self._in_dir:
                return self
            if _path_state(self.data_dir) != "dir":
                return self
            try:
                in_dir_fd = self._open_in_dir_lock(self.data_dir)
            except OSError as exc:
                raise DataDirectoryLockedError(self.data_dir) from exc
            old_fd = self._fd
            old_prelock = self._prelock_path
            try:
                self._check_foreign_prelocks(self.data_dir, ignore=old_prelock)
            except BaseException:
                _unlock_and_close(in_dir_fd)
                raise
            self._fd = in_dir_fd
            self._in_dir = True
            self._prelock_path = None
            _cleanup_prelock(old_fd, old_prelock)
        return self

    def _discard_created_target(self) -> None:
        """Roll back lock files for a newly created target that is being removed.

        When the lock is anchored in the new target directory, unlink its lock
        file while still holding the flock and release the lock so the caller
        can remove the empty directory.  When handoff failed before anchoring,
        remove any in-directory lock file created by the failed attempt while
        the pre-creation lock is still held; the caller's normal release will
        clean up the pre-creation lock.
        """

        with self._lock:
            if self._depth != 1 or self._fd is None:
                return
            if not self._in_dir:
                try:
                    (self.data_dir / _LOCK_NAME).unlink(missing_ok=True)
                except OSError:
                    pass
                return
            fd = self._fd
            self._fd = None
            self._in_dir = False
            self._prelock_path = None
            self._depth = 0
            with _REGISTRY_LOCK:
                if _ACTIVE_LOCKS.get(self.data_dir) is self:
                    _ACTIVE_LOCKS.pop(self.data_dir, None)
            _cleanup_prelock(fd, self.data_dir / _LOCK_NAME)

    def release(self) -> None:
        with self._lock:
            if self._depth <= 0:
                return
            self._depth -= 1
            if self._depth > 0:
                return
            fd = self._fd
            in_dir = self._in_dir
            prelock_path = self._prelock_path
            self._fd = None
            self._in_dir = False
            self._prelock_path = None
            with _REGISTRY_LOCK:
                if _ACTIVE_LOCKS.get(self.data_dir) is self:
                    _ACTIVE_LOCKS.pop(self.data_dir, None)
            if fd is None:
                return
            if in_dir:
                _unlock_and_close(fd)
            else:
                _cleanup_prelock(fd, prelock_path)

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
    Nested maintenance helpers within this context also reuse the acquired lock.
    """

    resolved = Path(data_dir).expanduser().resolve()
    active = _MAINTENANCE_LOCK.get()
    if active is not None and _paths_same_target(active.data_dir, resolved) and active.held:
        yield active
        return
    lock = DataDirLock(resolved)
    lock.acquire()
    token = _MAINTENANCE_LOCK.set(lock)
    try:
        yield lock
    finally:
        _MAINTENANCE_LOCK.reset(token)
        lock.release()


__all__ = [
    "DataDirLock",
    "DataDirectoryLockedError",
    "data_dir_lock",
]
