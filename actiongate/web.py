"""Loopback-only operator console. The agent transport has no access to launch links."""

from contextlib import contextmanager
import hmac
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


STATIC = Path(__file__).with_name("static")
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/console.css": ("console.css", "text/css; charset=utf-8"),
    "/console.js": ("console.js", "text/javascript; charset=utf-8"),
}
BOOTSTRAP_SECONDS = 300
SESSION_SECONDS = 3600
MAX_BODY = 65536


class WebError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _matches(value, expected):
    return bool(expected and isinstance(value, str) and value.isascii()
                and hmac.compare_digest(value, expected))


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, store, port):
        self.store = store
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(16)
        self._activity = threading.Condition()
        self._inflight = 0
        self._closing = False
        self._bootstrap = self._session = self._csrf = None
        self._bootstrap_until = self._session_until = 0
        super().__init__(("127.0.0.1", port), ConsoleHandler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.authority}"

    def issue_link(self):
        """Issue a private operator link. The caller must protect it from the agent."""
        with self._lock:
            self._bootstrap = secrets.token_urlsafe(32)
            self._bootstrap_until = time.monotonic() + BOOTSTRAP_SECONDS
            return f"{self.origin}/#key={self._bootstrap}"

    def exchange(self, token):
        with self._lock:
            if time.monotonic() >= self._bootstrap_until or not _matches(token, self._bootstrap):
                raise WebError(401, "This launch link is invalid or has expired.")
            self._bootstrap = None
            self._session = secrets.token_urlsafe(32)
            self._csrf = secrets.token_urlsafe(32)
            self._session_until = time.monotonic() + SESSION_SECONDS
            return {"session": self._session, "csrf": self._csrf}

    def authorize(self, authorization, csrf):
        with self._lock:
            if (time.monotonic() >= self._session_until or not self._session
                    or not _matches(authorization, f"Bearer {self._session}")):
                raise WebError(401, "Open a fresh launch link from the operator terminal.")
            if not _matches(csrf, self._csrf):
                raise WebError(403, "Invalid session request.")

    @contextmanager
    def operation(self):
        # Only fully received requests enter this section. Unauthenticated or slow
        # clients cannot hold shutdown open with a partially transmitted body.
        with self._activity:
            if self._closing:
                raise WebError(503, "Console is shutting down.")
            self._inflight += 1
        try:
            yield
        finally:
            with self._activity:
                self._inflight -= 1
                self._activity.notify_all()

    def server_close(self):
        with self._activity:
            self._closing = True
        super().server_close()
        with self._activity:
            self._activity.wait_for(lambda: self._inflight == 0)

    def process_request(self, request, address):
        request.settimeout(5)
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self._slots.release()


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "ActionGate"
    sys_version = ""

    def log_message(self, *args):
        # Request URLs, headers, and credential bodies never belong in diagnostic output.
        pass

    def _header(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def _local(self):
        if self._header("Host") != self.server.authority:
            raise WebError(403, "Invalid console host.")

    def _send(self, status, data, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; "
                         "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload, allow_nan=False).encode(), "application/json")

    def do_GET(self):
        try:
            self._local()
            if self.path not in ASSETS:
                raise WebError(404, "Page not found.")
            filename, mime = ASSETS[self.path]
            self._send(200, (STATIC / filename).read_bytes(), mime)
        except WebError as error:
            self._json(error.status, {"error": str(error)})

    def _body(self):
        length = self._header("Content-Length")
        if (self.headers.get_all("Transfer-Encoding") or not length
                or not re.fullmatch(r"[0-9]{1,6}", length) or int(length) > MAX_BODY):
            raise WebError(413, "Invalid request size.")
        if self._header("Content-Type") != "application/json":
            raise WebError(415, "Expected application/json.")
        raw = self.rfile.read(int(length))
        if len(raw) != int(length):
            raise WebError(400, "Incomplete request.")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise WebError(400, "Invalid JSON document.") from None
        if not isinstance(data, dict):
            raise WebError(400, "Expected a JSON object.")
        return data

    def do_POST(self):
        try:
            self._local()
            if self._header("Origin") != self.server.origin:
                raise WebError(403, "Invalid console origin.")
            if self.path != "/api/session":
                self.server.authorize(self._header("Authorization"), self._header("X-CSRF-Token"))
            data = self._body()
            with self.server.operation():
                result = self._dispatch(data)
            self._json(200, result)
        except WebError as error:
            self._json(error.status, {"error": str(error)})
        except ValueError as error:
            # GateError messages describe failed prerequisites and never include credentials.
            self._json(400, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception:
            self._json(500, {"error": "The broker could not complete this operation."})

    def _dispatch(self, data):
        store = self.server.store

        def string(key, *, optional=False):
            value = data.get(key)
            if optional and value is None:
                return None
            if not isinstance(value, str):
                raise WebError(400, f"Invalid {key}.")
            return value

        def policy_proof(*, creating_allowed):
            revision = data.get("revision")
            if revision is None:
                if not creating_allowed or "revision" not in data:
                    raise WebError(400, "Missing reviewed policy revision.")
            elif not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{32}", revision):
                raise WebError(400, "Invalid reviewed policy revision.")
            return {"revision": revision, "password": string("password"), "code": string("code", optional=True)}

        if self.path == "/api/session":
            return self.server.exchange(string("token"))
        if self.path == "/api/overview":
            return {"pending": store.pending(), "policies": store.policies(),
                    "capabilities": store.capabilities()}
        if self.path == "/api/approve":
            return store.approve(string("id"), string("digest"), password=string("password", optional=True),
                                 code=string("code", optional=True))
        if self.path == "/api/deny":
            return store.deny(string("id"))
        if self.path == "/api/policy/save":
            argv = data.get("argv")
            if not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv):
                raise WebError(400, "Command must be a JSON array of strings.")
            name, description, factor = string("name"), string("description"), string("factor")
            store.set_policy(name, description, argv, factor, operator_proof=policy_proof(creating_allowed=True))
            return {"saved": True}
        if self.path == "/api/policy/delete":
            name = string("name")
            store.delete_policy(name, operator_proof=policy_proof(creating_allowed=False))
            return {"deleted": True}
        raise WebError(404, "Operation not found.")


def create_server(store, port=0):
    """Bind to IPv4 loopback and return (server, one-time private operator URL)."""
    server = ConsoleServer(store, port)
    return server, server.issue_link()
