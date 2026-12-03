"""One-request-per-connection agent protocol. Authority comes from the Unix peer UID."""

import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import threading
import time

from .pathsecurity import PathSecurityError, require_safe_acl, trusted_system_uids


class TransportError(ValueError):
    """A local transport or agent request was rejected."""


_REQUEST_BYTES = 4096
_REPLY_BYTES = 2 * 1024 * 1024
_TIMEOUT = 4
_MAX_CLIENTS = 12
_PUBLIC_FIELDS = (
    "id", "name", "state", "created_at", "expires_at", "returncode", "stdout", "stderr",
)


def _peer_uid(conn: socket.socket) -> int:
    if sys.platform.startswith("linux"):
        cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        return struct.unpack("iII", cred)[1]
    if sys.platform == "darwin":
        # getpeereid(3) returns the effective credentials at connection setup.
        getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
        uint_ptr = ctypes.POINTER(ctypes.c_uint)
        getpeereid.argtypes = [ctypes.c_int, uint_ptr, uint_ptr]
        getpeereid.restype = ctypes.c_int
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        if getpeereid(conn.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0:
            return uid.value
    raise TransportError("Cannot verify the Unix peer identity on this system.")


def _socket_path(path) -> Path:
    path = Path(path)
    if not path.is_absolute() or not path.name or ".." in path.parts or str(path).startswith("//"):
        raise TransportError("Use an absolute socket path without '..' components.")
    return path


def _check_acl(path):
    try:
        require_safe_acl(path)
    except PathSecurityError as exc:
        raise TransportError(str(exc)) from exc


def _checked_directory(path: Path, owner: int):
    # A sandbox may map the host's root ownership to the overflow UID.
    system = trusted_system_uids()
    for directory in reversed(path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in system | {owner}:
            raise TransportError("Socket path contains an untrusted directory or symbolic link.")
        _check_acl(directory)
        writable = info.st_mode & 0o022
        sticky_system = info.st_uid in system and info.st_mode & stat.S_ISVTX
        if writable and (directory == path.parent or not sticky_system):
            raise TransportError("Socket directory is writable by another account.")
    parent = path.parent.lstat()
    if parent.st_uid != owner:
        raise TransportError("Socket directory must be owned by the broker account.")
    return parent


def _read_frame(conn: socket.socket, limit: int):
    data = bytearray()
    deadline = time.monotonic() + _TIMEOUT
    while len(data) <= limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TransportError("Local request timed out.")
        conn.settimeout(remaining)
        chunk = conn.recv(min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            break
    if len(data) > limit or not data.endswith(b"\n") or b"\n" in data[:-1]:
        raise TransportError("Expected one bounded newline-terminated JSON object.")
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise TransportError("Invalid JSON object.") from None
    if not isinstance(value, dict):
        raise TransportError("Invalid JSON object.")
    return value


def _send_frame(conn: socket.socket, value, limit: int):
    data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
    if len(data) > limit:
        raise TransportError("Message exceeds local protocol limit.")
    conn.settimeout(_TIMEOUT)
    conn.sendall(data)


class AgentServer:
    """Expose just submit and status to one configured, kernel-authenticated UID."""

    def __init__(self, store, path, *, agent_uid: int, development: bool = False):
        self.store = store
        self.path = _socket_path(path)
        if type(agent_uid) is not int or not 0 <= agent_uid < 2**32 - 1:
            raise TransportError("Configure a numeric agent UID.")
        owner = os.geteuid()
        if agent_uid == owner and not development:
            raise TransportError("Same-UID access requires explicit development mode.")
        if development and agent_uid != owner:
            raise TransportError("Development mode requires the operator UID as the agent UID.")
        if agent_uid in trusted_system_uids() and not (development and agent_uid == owner):
            raise TransportError("Use an unprivileged agent account.")
        self.agent_uid = agent_uid
        self.development = development
        self._listener = None
        self._lock_fd = None
        self._identity = None
        self._accept_thread = None
        self._stopping = threading.Event()
        self._workers = set()
        self._worker_lock = threading.Lock()

    def _lock_endpoint(self):
        lock_path = self.path.with_name("." + self.path.name + ".lock")
        fd = os.open(lock_path, os.O_NOFOLLOW | os.O_CREAT | os.O_RDWR | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise TransportError("Socket lock file has unsafe ownership or permissions.")
            _check_acl(lock_path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise TransportError("Another broker owns this socket.") from None
        except BaseException:
            os.close(fd)
            raise
        self._lock_fd = fd

    def _clear_stale_socket(self):
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise TransportError("An unexpected file occupies the socket path.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25)
            try:
                probe.connect(str(self.path))
            except OSError as exc:
                if exc.errno != errno.ECONNREFUSED:
                    raise TransportError("Cannot establish whether the existing socket is stale.") from exc
            else:
                raise TransportError("Another service is listening on this socket.")
        self.path.unlink()

    def start(self):
        if self._listener is not None:
            raise TransportError("Broker socket already started.")
        try:
            parent = _checked_directory(self.path, os.geteuid())
            self._lock_endpoint()
            self._clear_stale_socket()
            self._listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener.bind(str(self.path))
            info = self.path.lstat()
            self._identity = (info.st_dev, info.st_ino)
            if not self.development and info.st_gid != parent.st_gid:
                os.chown(self.path, -1, parent.st_gid)
            os.chmod(self.path, 0o600 if self.development else 0o660)
            _check_acl(self.path)
            self._listener.listen(_MAX_CLIENTS)
            self._listener.settimeout(0.25)
            self._stopping.clear()
            self._accept_thread = threading.Thread(target=self._accept, daemon=True)
            self._accept_thread.start()
        except OSError as exc:
            self.close()
            raise TransportError(f"Cannot start agent socket: {exc}") from exc
        except BaseException:
            self.close()
            raise
        return self

    def _accept(self):
        listener = self._listener
        while not self._stopping.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._worker_lock:
                if len(self._workers) >= _MAX_CLIENTS:
                    conn.close()
                    continue
                thread = threading.Thread(target=self._handle, args=(conn,), daemon=True)
                self._workers.add(thread)
                thread.start()

    def _handle(self, conn):
        try:
            with conn:
                try:
                    if _peer_uid(conn) != self.agent_uid:
                        raise TransportError("Agent UID is not allowed.")
                    message = _read_frame(conn, _REQUEST_BYTES)
                    if (message.keys() == {"op", "name"} and message["op"] == "submit"
                            and isinstance(message["name"], str)):
                        record = self.store.submit(message["name"])
                    elif (message.keys() == {"op", "id"} and message["op"] == "status"
                            and isinstance(message["id"], str)):
                        record = self.store.get(message["id"])
                    else:
                        raise TransportError("Unknown operation or invalid fields.")
                    result = {field: record[field] for field in _PUBLIC_FIELDS if field in record}
                    _send_frame(conn, {"ok": True, "result": result}, _REPLY_BYTES)
                except ValueError as exc:
                    _send_frame(conn, {"ok": False, "error": str(exc)[:256]}, _REPLY_BYTES)
                except Exception:
                    _send_frame(conn, {"ok": False, "error": "Broker request failed."}, _REPLY_BYTES)
        except OSError:
            pass  # The agent may close its connection before receiving its reply.
        finally:
            with self._worker_lock:
                self._workers.discard(threading.current_thread())

    def close(self):
        self._stopping.set()
        try:
            if self._listener is not None:
                self._listener.close()
            if self._accept_thread is not None and self._accept_thread.is_alive():
                self._accept_thread.join()
            with self._worker_lock:
                workers = list(self._workers)
            for worker in workers:
                worker.join()
            if self._identity is not None:
                try:
                    info = self.path.lstat()
                    if (info.st_dev, info.st_ino) == self._identity:
                        self.path.unlink()
                except FileNotFoundError:
                    pass
        finally:
            if self._lock_fd is not None:
                os.close(self._lock_fd)  # Leave the lock inode available to future brokers.
            self._lock_fd = self._listener = self._identity = self._accept_thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.close()


class AgentClient:
    """Broker requests. Pin broker_uid when it is supplied by harness configuration."""

    def __init__(self, path, *, broker_uid: int | None = None):
        self.path = _socket_path(path)
        self.broker_uid = broker_uid

    def _request(self, message):
        try:
            owner = self.path.parent.lstat().st_uid if self.broker_uid is None else self.broker_uid
            _checked_directory(self.path, owner)
            info = self.path.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != owner:
                raise TransportError("Unexpected socket file or owner.")
            _check_acl(self.path)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(_TIMEOUT)
                conn.connect(str(self.path))
                if _peer_uid(conn) != owner:
                    raise TransportError("Unexpected broker UID.")
                _send_frame(conn, message, _REQUEST_BYTES)
                reply = _read_frame(conn, _REPLY_BYTES)
        except OSError as exc:
            raise TransportError(f"Agent socket unavailable: {exc}") from exc
        if reply.get("ok") is not True:
            raise TransportError(str(reply.get("error", "Broker rejected request.")))
        if not isinstance(reply.get("result"), dict):
            raise TransportError("Invalid broker response.")
        return reply["result"]

    def submit(self, name: str):
        return self._request({"op": "submit", "name": name})

    def get(self, request_id: str):
        return self._request({"op": "status", "id": request_id})
