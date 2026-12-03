"""Private operator state and execution for ActionGate's local broker."""
import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import selectors
import signal
import sqlite3
import stat
import subprocess
import time

from . import factors
from .protocol import ACTION_NAME
from .pathsecurity import require_safe_acl, trusted_system_uids


class GateError(ValueError):
    """An expected denial or invalid configuration, suitable for operator display."""


REQUEST_TTL = 180
RUN_TIMEOUT = 30
MAX_OUTPUT = 16 * 1024  # per stream
MAX_PENDING = 64
MAX_HISTORY = 128
FACTORS = ("password", "password+totp", "biometric", "biometric+totp")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS operator (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    password TEXT NOT NULL,
    totp TEXT, last_counter INTEGER NOT NULL DEFAULT -1,
    enrolling TEXT, enrolling_until REAL,
    failures INTEGER NOT NULL DEFAULT 0, last_failure REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS policies (
    name TEXT PRIMARY KEY, description TEXT NOT NULL, argv TEXT NOT NULL,
    factor TEXT NOT NULL, revision TEXT NOT NULL, executable TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
    argv TEXT NOT NULL, factor TEXT NOT NULL, revision TEXT NOT NULL,
    executable TEXT NOT NULL, digest TEXT NOT NULL,
    state TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL,
    returncode INTEGER, stdout TEXT NOT NULL DEFAULT '', stderr TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS request_state ON requests(state, created_at);
"""


def _json(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _trusted_uids():
    return trusted_system_uids() | {os.geteuid()}


def _trusted_directory(path, owners):
    require_safe_acl(path)
    info = path.stat()
    writable = info.st_mode & 0o022
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners
            or (writable and not info.st_mode & stat.S_ISVTX)):
        raise GateError(f"Untrusted directory in path: {path}")


def _check_parents(path):
    owners = _trusted_uids()
    for parent in reversed(path.parents):
        _trusted_directory(parent, owners)
        if parent.is_symlink() and parent.lstat().st_uid not in owners:
            raise GateError(f"Untrusted symbolic link: {parent}")


def _private_directory(path):
    path = Path(path).expanduser().absolute()
    if ".." in path.parts:
        raise GateError("Use an absolute state path without '..'.")
    # Inspect each existing ancestor before creating its child.
    owners = _trusted_uids()
    for entry in [*reversed(path.parents), path]:
        try:
            entry.mkdir(mode=0o700)
        except FileExistsError:
            pass
        _trusted_directory(entry, owners)
        if entry.is_symlink() and entry.lstat().st_uid not in owners:
            raise GateError(f"Untrusted symbolic link: {entry}")
    if path.is_symlink():
        raise GateError("The private state directory cannot be a symbolic link.")
    path = path.resolve(strict=True)
    _check_parents(path)
    info = path.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise GateError("State directory must be owned by the operator and have mode 0700.")
    return path


def _private_fd(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        require_safe_acl(path)
    except BaseException:
        os.close(fd)
        raise
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or info.st_mode & 0o077):
        os.close(fd)
        raise GateError(f"Private file must be operator-owned, mode 0600: {path}")
    return fd


def _executable(path):
    try:
        _check_parents(path)
        require_safe_acl(path)
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in _trusted_uids()
                or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                or not os.access(path, os.X_OK)):
            raise GateError("Executable must be trusted, executable, and have no set-ID bits.")
        return _json([info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns, info.st_mode])
    except OSError as exc:
        raise GateError("Cannot inspect the configured executable.") from exc


def _view(row):
    data = dict(row)
    data.pop("executable")
    data["argv"] = json.loads(data["argv"])
    return data


def _valid_text(value, limit):
    return isinstance(value, str) and len(value) <= limit and (not value or value.isprintable())


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _await_exit(process, deadline):
    # Leave the leader waitable until group cleanup. Its PID cannot be reused
    # for an unrelated process group while it is still our unreaped child.
    if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
        while True:
            try:
                event = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except OSError as exc:
                if exc.errno not in (errno.ENOSYS, errno.ENOTSUP, errno.EINVAL):
                    raise
                break
            if event is not None and event.si_pid == process.pid:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(0.02, remaining))
    try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
        return True
    except subprocess.TimeoutExpired:
        return False


def _run(argv):
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    clipped = set()
    timed_out = False
    try:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C"}, close_fds=True,
            start_new_session=True, umask=0o077,
        )
    except (OSError, ValueError):
        return "failed", None, "", "Could not launch the configured executable."
    deadline = time.monotonic() + RUN_TIMEOUT
    try:
        with selectors.DefaultSelector() as selector:
            for name in buffers:
                selector.register(getattr(process, name), selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                for key, _ in selector.select(min(remaining, 0.25)):
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    buffer = buffers[key.data]
                    capacity = MAX_OUTPUT - len(buffer)
                    buffer.extend(chunk[:capacity])
                    if len(chunk) > capacity:
                        clipped.add(key.data)
            if not timed_out:
                timed_out = not _await_exit(process, deadline)
    finally:
        if process.returncode is None:
            _kill_group(process)
        process.stdout.close()
        process.stderr.close()
        process.wait()
    output = {name: data.decode("utf-8", "replace") + ("\n[output truncated]" if name in clipped else "")
              for name, data in buffers.items()}
    if timed_out:
        output["stderr"] += "\n[execution timed out]"
    state = "succeeded" if process.returncode == 0 and not timed_out else "failed"
    return state, process.returncode, output["stdout"], output["stderr"]


class Store:
    def __init__(self, state_dir):
        self.state_dir = _private_directory(state_dir)
        self.database = self.state_dir / "gate.sqlite3"
        os.close(_private_fd(self.database))
        with self._db() as db:
            db.executescript(_SCHEMA)

    @contextlib.contextmanager
    def _db(self, write=False):
        with contextlib.closing(sqlite3.connect(self.database, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            if write:
                db.execute("BEGIN IMMEDIATE")
            with db:
                yield db

    @contextlib.contextmanager
    def _execution_lock(self, exclusive=False):
        with os.fdopen(_private_fd(self.state_dir / ".execute.lock"), "r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield

    def initialize(self, password):
        with self._db(write=True) as db:
            if db.execute("SELECT 1 FROM operator").fetchone():
                raise GateError("Operator is already initialized.")
            db.execute("INSERT INTO operator(singleton,password) VALUES(1,?)",
                       (factors.hash_password(password),))

    def _operator(self, db):
        row = db.execute("SELECT * FROM operator WHERE singleton=1").fetchone()
        if not row:
            raise GateError("Initialize the operator first.")
        return row

    def ensure_initialized(self):
        with self._db() as db:
            self._operator(db)

    def recover(self):
        with self._execution_lock(exclusive=True), self._db(write=True) as db:
            db.execute("""UPDATE requests SET state='interrupted', stderr=
                       'Broker stopped during execution. Outcome unknown; inspect before resubmitting.'
                       WHERE state='running'""")
            self._expire(db)

    def _check_throttle(self, op):
        if op["failures"] >= 5 and time.time() < op["last_failure"] + 60:
            raise GateError("Authentication temporarily locked. Retry after a minute.")

    def _auth_failed(self, db, op):
        now = time.time()
        count = op["failures"] + 1 if now < op["last_failure"] + 60 else 1
        db.execute("UPDATE operator SET failures=?,last_failure=?", (count, now))
        db.commit()  # Failed attempts survive both this denial and process restart.
        raise GateError("Authentication failed.")

    def _password(self, db, op, password):
        self._check_throttle(op)
        if not isinstance(password, str) or not factors.verify_password(password, op["password"]):
            self._auth_failed(db, op)

    def _code(self, db, op, code):
        if not op["totp"]:
            raise GateError("Authenticator enrollment is required.")
        counter = factors.verify_totp(op["totp"], code, op["last_counter"])
        if counter is None:
            self._auth_failed(db, op)
        db.execute("UPDATE operator SET last_counter=?", (counter,))

    def begin_totp(self, password, code=None):
        with self._db(write=True) as db:
            op = self._operator(db)
            self._password(db, op, password)
            if op["totp"]:
                self._code(db, op, code)
            secret = factors.new_totp_secret()
            db.execute("UPDATE operator SET enrolling=?,enrolling_until=?", (secret, time.time() + 300))
            return secret

    def confirm_totp(self, secret, code):
        with self._db(write=True) as db:
            op = self._operator(db)
            self._check_throttle(op)
            if (not op["enrolling"] or op["enrolling_until"] < time.time()
                    or not isinstance(secret, str) or not secret.isascii()
                    or not hmac.compare_digest(op["enrolling"], secret)):
                raise GateError("No matching enrollment. Begin enrollment again.")
            counter = factors.verify_totp(secret, code)
            if counter is None:
                self._auth_failed(db, op)
            db.execute("""UPDATE operator SET totp=?,last_counter=?,enrolling=NULL,
                       enrolling_until=NULL""", (secret, counter))
            db.execute("UPDATE requests SET state='revoked' WHERE state='pending' AND factor LIKE '%+totp'")

    def capabilities(self):
        with self._db() as db:
            return {"biometric": factors.biometric_available(), "totp": bool(self._operator(db)["totp"])}

    @contextlib.contextmanager
    def _native_decision(self, reason):
        if reason is None:
            yield True
            return
        # All CLI and HTTP instances for this store share one operator sensor.
        # A second request must be reviewed again once the active prompt closes.
        with os.fdopen(_private_fd(self.state_dir / ".biometric.lock"), "r+b") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise GateError("Another biometric approval is active.") from None
            yield factors.verify_biometric(reason)

    def _admin_context(self, db, name):
        op = self._operator(db)
        existing = db.execute("SELECT * FROM policies WHERE name=?", (name,)).fetchone()
        has_biometric = db.execute(
            "SELECT EXISTS(SELECT 1 FROM policies WHERE factor LIKE 'biometric%')"
        ).fetchone()[0]
        policy = dict(existing) if existing is not None else None
        return op, policy, bool(has_biometric)

    @contextlib.contextmanager
    def _policy_write(self, name, proposed, proof):
        if proof is None:  # Trusted local operator CLI or library.
            with self._db(write=True) as db:
                yield db
            return
        if not isinstance(proof, dict):
            raise GateError("Missing operator credentials.")
        deadline = time.monotonic() + 120
        with self._db(write=True) as db:
            op, old, has_biometric = self._admin_context(db, name)
            revision = old["revision"] if old else None
            if "revision" not in proof or proof["revision"] != revision:
                raise GateError("Policy changed. Refresh and review the current rule.")
            if proposed is None and old is None:
                raise GateError("Unknown action.")
            self._password(db, op, proof.get("password"))
            credentials = (op["password"], op["totp"])
        reason = None
        if has_biometric or (proposed and proposed["factor"].startswith("biometric")):
            operation = "Delete" if proposed is None else "Save"
            rule = proposed or old
            argv = rule["argv"] if proposed is None else _json(rule["argv"])
            digest = hashlib.sha256(_json([operation, name, old, proposed]).encode()).hexdigest()
            preview = argv if len(argv) <= 1024 else argv[:1024] + " … (see full rule in review)"
            reason = f"{operation} rule {name} ({rule['factor']}) {preview} · review {digest[:16]}"
        with self._native_decision(reason) as native_ok, self._db(write=True) as db:
            current, current_rule, current_biometric = self._admin_context(db, name)
            self._check_throttle(current)
            if (time.monotonic() >= deadline or credentials != (current["password"], current["totp"])
                    or old != current_rule or has_biometric != current_biometric):
                raise GateError("Policy or authentication requirements changed. Review the edit again.")
            if not native_ok:
                self._auth_failed(db, current)
            if current["totp"]:
                self._code(db, current, proof.get("code"))
            # The durable OTP claim and caller's policy edit commit together.
            yield db

    def set_policy(self, name, description, argv, factor, *, operator_proof=None):
        if not isinstance(name, str) or not ACTION_NAME.fullmatch(name):
            raise GateError("Use 1–64 letters, numbers, dots, underscores or hyphens for the action name.")
        if not _valid_text(description, 256):
            raise GateError("Description must be a printable string of at most 256 characters.")
        if (not isinstance(argv, list) or not 1 <= len(argv) <= 64
                or not all(_valid_text(v, 2048) for v in argv) or not os.path.isabs(argv[0])):
            raise GateError("Use an absolute executable and at most 64 fixed, printable arguments.")
        if factor not in FACTORS:
            raise GateError("Unknown authentication policy.")
        try:
            source = Path(argv[0])
            _check_parents(source)
            require_safe_acl(source)
            if source.is_symlink() and source.lstat().st_uid not in _trusted_uids():
                raise GateError("Untrusted executable symbolic link.")
            path = source.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise GateError("Cannot resolve executable path.") from exc
        identity = _executable(path)
        argv = [str(path), *argv[1:]]
        proposed = {"name": name, "description": description, "argv": argv,
                    "factor": factor, "executable": identity}
        with self._policy_write(name, proposed, operator_proof) as db:
            op = self._operator(db)
            if factor.endswith("+totp") and not op["totp"]:
                raise GateError("Enroll an authenticator before requiring a code.")
            if factor.startswith("biometric") and not factors.biometric_available():
                raise GateError("The native biometric helper is unavailable.")
            db.execute("INSERT OR REPLACE INTO policies VALUES(?,?,?,?,?,?)",
                       (name, description, _json(argv), factor, secrets.token_hex(16), identity))
            db.execute("UPDATE requests SET state='revoked' WHERE name=? AND state='pending'", (name,))
            return _view(db.execute("SELECT * FROM policies WHERE name=?", (name,)).fetchone())

    def delete_policy(self, name, *, operator_proof=None):
        with self._policy_write(name, None, operator_proof) as db:
            if not db.execute("DELETE FROM policies WHERE name=?", (name,)).rowcount:
                raise GateError("Unknown action.")
            db.execute("UPDATE requests SET state='revoked' WHERE name=? AND state='pending'", (name,))

    def policies(self):
        with self._db() as db:
            return [_view(r) for r in db.execute("SELECT * FROM policies ORDER BY name")]

    def _expire(self, db):
        now = time.time()
        db.execute("""UPDATE requests SET state='expired' WHERE state='pending'
                   AND (expires_at<=? OR created_at>?)""", (now, now))

    def submit(self, name):
        if not isinstance(name, str) or not ACTION_NAME.fullmatch(name):
            raise GateError("Unknown action.")
        with self._db(write=True) as db:
            self._expire(db)
            policy = db.execute("SELECT * FROM policies WHERE name=?", (name,)).fetchone()
            if not policy:
                raise GateError("Unknown action.")
            if db.execute("SELECT count(*) FROM requests WHERE state IN ('pending','running')").fetchone()[0] >= MAX_PENDING:
                raise GateError("Approval queue is full.")
            db.execute("""DELETE FROM requests WHERE id IN (SELECT id FROM requests
                       WHERE state NOT IN ('pending','running') ORDER BY created_at DESC LIMIT -1 OFFSET ?)""",
                       (MAX_HISTORY,))
            request_id = secrets.token_hex(24)
            created = time.time()
            expires = created + REQUEST_TTL
            digest = hashlib.sha256(_json([request_id, created, expires, dict(policy)]).encode()).hexdigest()
            db.execute("""INSERT INTO requests (id,name,description,argv,factor,revision,executable,
                       digest,state,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,'pending',?,?)""",
                       (request_id, policy["name"], policy["description"], policy["argv"], policy["factor"],
                        policy["revision"], policy["executable"], digest, created, expires))
            return _view(self._get(db, request_id))

    def _get(self, db, request_id):
        row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if not row:
            raise GateError("Unknown request.")
        return row

    def get(self, request_id):
        with self._db(write=True) as db:
            self._expire(db)
            return _view(self._get(db, request_id))

    def pending(self):
        with self._db(write=True) as db:
            self._expire(db)
            return [_view(row) for row in db.execute(
                "SELECT * FROM requests WHERE state='pending' ORDER BY created_at")]

    def deny(self, request_id):
        with self._db(write=True) as db:
            self._expire(db)
            if not db.execute("UPDATE requests SET state='denied' WHERE id=? AND state='pending'",
                              (request_id,)).rowcount:
                raise GateError("Request is no longer pending.")
            return _view(self._get(db, request_id))

    def _reviewed(self, db, request_id, digest):
        self._expire(db)
        row = self._get(db, request_id)
        if row["state"] != "pending":
            raise GateError("Request is no longer pending.")
        if not isinstance(digest, str) or not digest.isascii() or not hmac.compare_digest(row["digest"], digest):
            raise GateError("Review does not match this request.")
        policy = db.execute("SELECT revision FROM policies WHERE name=?", (row["name"],)).fetchone()
        if not policy or row["revision"] != policy["revision"]:
            raise GateError("Policy changed. Submit a new request.")
        return row

    def approve(self, request_id, digest, password=None, code=None):
        with self._execution_lock():
            with self._db(write=True) as db:
                row = self._reviewed(db, request_id, digest)
                self._check_throttle(self._operator(db))
            biometric = row["factor"].startswith("biometric")
            reason = None
            if biometric:
                details = row["argv"]
                if len(details) > 1024:
                    details = details[:1024] + " … (see full action in review)"
                reason = f"Approve {row['name']} {details} · review {row['digest'][:16]}"
            # Re-check after any native prompt; another operator can deny or
            # change the policy while the native sensor awaits a response.
            with self._native_decision(reason) as biometrics_ok, self._db(write=True) as db:
                row = self._reviewed(db, request_id, digest)
                op = self._operator(db)
                self._check_throttle(op)
                if biometric:
                    if not biometrics_ok:
                        self._auth_failed(db, op)
                else:
                    self._password(db, op, password)
                if row["factor"].endswith("+totp"):
                    self._code(db, op, code)
                argv = json.loads(row["argv"])
                if row["executable"] != _executable(Path(argv[0])):
                    raise GateError("Executable changed. Review and save the policy again.")
                # Authentication may have crossed the expiration boundary.
                self._reviewed(db, request_id, digest)
                db.execute("UPDATE requests SET state='running' WHERE id=?", (request_id,))
            # This durable claim is never replayed, even after a crash.
            try:
                state, status, out, err = _run(argv)
            except BaseException:
                # An interrupted wait cannot establish what the target did.
                with self._db(write=True) as db:
                    db.execute("""UPDATE requests SET state='interrupted', stderr=
                               'Executor interrupted. Inspect the outcome before resubmitting.'
                               WHERE id=? AND state='running'""", (request_id,))
                raise
            with self._db(write=True) as db:
                db.execute("""UPDATE requests SET state=?,returncode=?,stdout=?,stderr=?
                           WHERE id=? AND state='running'""", (state, status, out, err, request_id))
                return _view(self._get(db, request_id))
