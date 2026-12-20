"""Cross-platform advisory process lock for SQLite database files."""

from __future__ import annotations

import errno
import os
import threading
from pathlib import Path
from types import TracebackType
from typing import Any

if os.name == "nt":
    import msvcrt

    fcntl: Any = None
else:
    import fcntl

    msvcrt = None  # type: ignore[assignment]

_LOCK_CONTENTION_ERRNOS = frozenset(
    {
        errno.EAGAIN,
        errno.EACCES,
        errno.EWOULDBLOCK,
        errno.EDEADLK,
    }
)
_WINDOWS_LOCK_VIOLATION = 33


class SqliteLockContentionError(RuntimeError):
    """Raised when another live process already holds the SQLite advisory lock."""


def _is_memory_sqlite_path(sqlite_path: str) -> bool:
    normalized = sqlite_path.strip().lower()
    return normalized == ":memory:" or normalized.startswith("file::memory:")


def _is_contention_error(exc: OSError) -> bool:
    if isinstance(exc, (BlockingIOError, PermissionError)):
        return True
    if exc.errno in _LOCK_CONTENTION_ERRNOS:
        return True
    return getattr(exc, "winerror", None) == _WINDOWS_LOCK_VIOLATION


class SqliteProcessLock:
    """Non-blocking advisory sidecar lock preventing dual-process SQLite writes."""

    def __init__(self, sqlite_path: str) -> None:
        self.sqlite_path = sqlite_path
        self._is_memory = _is_memory_sqlite_path(sqlite_path)
        self._lock_path: Path | None = (
            None if self._is_memory else Path(f"{sqlite_path}.lock")
        )
        self._fd: int | None = None
        self._thread_lock = threading.Lock()
        self.acquired = False

    @property
    def lock_path(self) -> Path | None:
        """Return the sidecar lock file path, or None for in-memory SQLite paths."""
        return self._lock_path

    def acquire(self) -> bool:
        """Attempt non-blocking acquisition; return False immediately on contention."""
        with self._thread_lock:
            if self.acquired:
                return True
            if self._is_memory or self._lock_path is None:
                self.acquired = True
                return True

            self._lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self._lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                os.close(fd)
                if _is_contention_error(exc):
                    return False
                raise
            except BaseException:
                os.close(fd)
                raise

            # Best-effort PID breadcrumb for operator diagnostics.
            try:
                pid_bytes = f"{os.getpid()}\n".encode("ascii")
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, pid_bytes)
                os.ftruncate(fd, len(pid_bytes))
                os.lseek(fd, 0, os.SEEK_SET)
            except OSError:
                pass

            self._fd = fd
            self.acquired = True
            return True

    def release(self) -> None:
        """Release the advisory lock and close its file descriptor idempotently."""
        with self._thread_lock:
            if self._is_memory:
                self.acquired = False
                return
            fd = self._fd
            self._fd = None
            self.acquired = False
            if fd is None:
                return
            try:
                if os.name == "nt":
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                os.close(fd)

    def __enter__(self) -> SqliteProcessLock:
        if not self.acquire():
            raise SqliteLockContentionError(
                f"SQLite process lock is already held: {self._lock_path}"
            )
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()
