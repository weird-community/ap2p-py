from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import tempfile
from pathlib import Path
from typing import Optional

from .crypto import Ap2pError, NamespaceConfig, SealedExport, SealedStateGuard, Session


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _sync_dir(directory: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dfd = os.open(directory, flags)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _ensure_secure_dir(d: Path) -> None:
    if not d.exists() and not d.is_symlink():
        d.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.name != "nt":
            os.chmod(d, 0o700)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError("custody path is not a directory")
    if os.name != "nt":
        if st.st_uid != os.geteuid():
            raise PermissionError("custody directory owned by another user")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o077 != 0:
            raise PermissionError(f"permissive custody directory mode: {oct(mode)}")


def _read_secure_file(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("custody file is not a regular file")
        if os.name != "nt":
            if st.st_uid != os.geteuid():
                raise PermissionError("custody file owned by another user")
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o077 != 0:
                raise PermissionError(f"permissive keyfile mode: {oct(mode)}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("custody file exceeds size limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _write_atomic_0600(target: Path, data: bytes) -> None:
    _ensure_secure_dir(target.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    try:
        if os.name != "nt":
            os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, target)
        _sync_dir(target.parent)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _bind_slot(guard: SealedStateGuard, slot: str) -> None:
    existing = guard.slot
    if existing is None:
        guard.set_slot(slot)
    elif existing != slot:
        raise Ap2pError("state guard slot mismatch")


class KeyfileCustody:
    """`0600` keyfile custody with `0700` dir, `O_NOFOLLOW`, SHA-256 filenames, slot binding, and key zeroing."""

    def __init__(self, directory: str | Path, cfg: NamespaceConfig, key: bytes | bytearray) -> None:
        self._dir = Path(directory)
        self._cfg = cfg
        self._key = bytearray(key)
        self._closed = False
        self._lock = asyncio.Lock()

    @classmethod
    def open(cls, directory: str | Path, cfg: NamespaceConfig) -> KeyfileCustody:
        d = Path(directory)
        _ensure_secure_dir(d)
        key_path = d / f"{_sha256_hex(cfg.storage_prefix())}.key"
        try:
            key = _read_secure_file(key_path)
            if len(key) != 32:
                raise ValueError("invalid keyfile length")
        except FileNotFoundError:
            fresh = bytearray(os.urandom(32))
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(key_path, flags, 0o600)
                try:
                    if os.name != "nt":
                        os.fchmod(fd, 0o600)
                    view = memoryview(fresh)
                    written = 0
                    while written < len(fresh):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise OSError("short write")
                        written += n
                    os.fsync(fd)
                finally:
                    os.close(fd)
                _sync_dir(d)
                key = bytes(fresh)
            except FileExistsError:
                key = _read_secure_file(key_path)
                if len(key) != 32:
                    raise ValueError("invalid keyfile length")
            finally:
                for i in range(len(fresh)):
                    fresh[i] = 0
        return cls(d, cfg, key)

    def _require_key(self) -> bytes:
        if self._closed:
            raise Ap2pError("custody closed")
        return bytes(self._key)

    def _session_path(self, session_id: str) -> Path:
        return self._dir / f"{_sha256_hex(session_id)}.sealed"

    async def save_session(
        self, session_id: str, session: Session, guard: SealedStateGuard
    ) -> SealedExport:
        if not session_id:
            raise ValueError("empty session id")
        async with self._lock:
            key = self._require_key()
            _bind_slot(guard, f"session:{session_id}")
            exp = session.export_sealed(key, guard)
            _write_atomic_0600(self._session_path(session_id), exp.blob)
            return exp

    async def seal_and_save(
        self,
        session_id: str,
        session: Session,
        guard: SealedStateGuard,
        plaintext: bytes,
        *,
        their_bundle_json: Optional[str] = None,
        context: Optional[str] = None,
    ) -> bytes:
        if not session_id:
            raise ValueError("empty session id")
        async with self._lock:
            key = self._require_key()
            _bind_slot(guard, f"session:{session_id}")
            env = session.seal(
                plaintext, their_bundle_json=their_bundle_json, context=context
            )
            exp = session.export_sealed(key, guard)
            _write_atomic_0600(self._session_path(session_id), exp.blob)
            return env

    async def load_session(
        self, session_id: str, expected: SealedStateGuard
    ) -> tuple[Session, SealedStateGuard]:
        if not session_id:
            raise ValueError("empty session id")
        async with self._lock:
            key = self._require_key()
            _bind_slot(expected, f"session:{session_id}")
            blob = _read_secure_file(self._session_path(session_id))
            return Session.import_sealed(self._cfg, key, blob, expected)

    def close(self) -> None:
        if not self._closed:
            for i in range(len(self._key)):
                self._key[i] = 0
            self._closed = True

    def __enter__(self) -> KeyfileCustody:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__
