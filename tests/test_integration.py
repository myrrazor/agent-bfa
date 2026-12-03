"""Opt-in Linux test with distinct kernel UIDs in a disposable container."""

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen


def authenticator_code(seed, counter):
    digest = hmac.new(base64.b32decode(seed), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 1_000_000:06d}"


def post(origin, path, payload, session=None):
    headers = {"Content-Type": "application/json", "Origin": origin}
    if session:
        headers["Authorization"] = "Bearer " + session["session"]
        headers["X-CSRF-Token"] = session["csrf"]
    request = Request(origin + path, data=json.dumps(payload).encode(), headers=headers)
    with urlopen(request, timeout=10) as response:
        return json.load(response)


@unittest.skipUnless(
    os.environ.get("ACTIONGATE_UID_TEST") == "1" and sys.platform == "linux" and os.geteuid() == 0,
    "run explicitly as root inside a disposable Linux container",
)
class SeparateUsers(unittest.TestCase):
    def test_agent_requires_operator_approval_for_private_file(self):
        operator, agent, bystander, shared_group = 12001, 12002, 12003, 12004
        cli = [sys.executable, "-m", "actiongate"]

        def identity(uid):
            return dict(user=uid, group=uid, extra_groups=[shared_group])

        def run(uid, args, *, check=True, input_data=None):
            return subprocess.run(args, **identity(uid), capture_output=True, text=True,
                                  input=input_data, check=check, timeout=15)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            private = root / "private"
            private.mkdir(mode=0o700)
            os.chown(private, operator, operator)
            shared = root / "socket"
            shared.mkdir()
            os.chown(shared, operator, shared_group)
            shared.chmod(0o750)
            state = private / "state"
            fixture = private / "report"
            fixture.write_text("authorized fixture output\n")
            os.chown(fixture, operator, operator)
            fixture.chmod(0o600)
            cat = "/usr/bin/cat"
            self.assertNotEqual(run(agent, [cat, str(fixture)], check=False).returncode, 0)

            password = secrets.token_urlsafe(32)
            # The enrollment helper is a trusted operator subprocess. Its password and
            # codes travel via pipes and are generated fresh for each temporary store.
            setup = """
import json, sys, time
from actiongate.core import Store
from tests.test_integration import authenticator_code
store = Store(sys.argv[1])
password = json.load(sys.stdin)
store.initialize(password)
seed = store.begin_totp(password)
# The previous step models an authenticator 30 seconds behind the operator.
remaining = 30 - time.time() % 30
if remaining < 2:
    time.sleep(remaining + 0.1)
store.confirm_totp(seed, authenticator_code(seed, int(time.time()) // 30 - 1))
print(seed)
"""
            seed = run(operator, [sys.executable, "-c", setup, str(state)],
                       input_data=json.dumps(password)).stdout.strip()
            operator_cli = [*cli, "--state", str(state)]
            name = "read-report"
            run(operator, [*operator_cli, "policy", "set", name, "--description", "Read the fixture",
                           "--factor", "password+totp", "--", cat, str(fixture)])
            socket_path = str(shared / "agent.sock")
            server = subprocess.Popen(
                [*operator_cli, "serve", "--socket", socket_path, "--agent-uid", str(agent), "--web"],
                **identity(operator), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                launch_file = state / "operator-url"
                deadline = time.monotonic() + 10
                while not launch_file.exists() and time.monotonic() < deadline:
                    if server.poll() is not None:
                        self.fail("Broker failed to start: " + server.stderr.read())
                    time.sleep(0.05)
                self.assertTrue(launch_file.exists(), "missing operator launch link")
                self.assertNotEqual(run(agent, [cat, str(launch_file)], check=False).returncode, 0)
                url = urlsplit(run(operator, [cat, str(launch_file)]).stdout.strip())
                origin = f"{url.scheme}://{url.netloc}"
                token = parse_qs(url.fragment)["key"][0]
                session = post(origin, "/api/session", {"token": token})
                peer = ["--socket", socket_path, "--broker-uid", str(operator)]
                # The bystander has exactly the shared group needed to connect. The
                # broker must still reject it using credentials supplied by the kernel.
                connect = """
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
    sock.settimeout(5)
    sock.connect(sys.argv[1])
    print(sock.makefile().readline(), end="")
"""
                rejection = json.loads(run(bystander, [sys.executable, "-c", connect, socket_path]).stdout)
                self.assertFalse(rejection["ok"])
                self.assertIn("UID", rejection["error"])
                first = json.loads(run(agent, [*cli, "request", name, *peer]).stdout)
                self.assertEqual(first["state"], "pending")
                self.assertNotIn("digest", first)
                self.assertFalse(first["stdout"])
                overview = post(origin, "/api/overview", {}, session)
                request, = overview["pending"]
                self.assertEqual(request["id"], first["id"])
                self.assertEqual(request["argv"], [cat, str(fixture)])
                self.assertEqual(request["factor"], "password+totp")
                code = authenticator_code(seed, int(time.time()) // 30)
                credential = {"password": password, "code": code}
                post(origin, "/api/approve", {**credential, "id": first["id"],
                                              "digest": request["digest"]}, session)
                result = json.loads(run(agent, [*cli, "status", first["id"], *peer]).stdout)
                self.assertEqual((result["state"], result["returncode"], result["stdout"]),
                                 ("succeeded", 0, "authorized fixture output\n"))

                # Possession of the web session and just the password cannot weaken
                # the rule for subsequent requests after the operator enrolled TOTP.
                rule, = overview["policies"]
                weaker = {"name": name, "argv": [cat, str(fixture)], "description": "Read the fixture",
                          "factor": "password", "password": password, "revision": rule["revision"]}
                with self.assertRaises(HTTPError) as denied:
                    post(origin, "/api/policy/save", weaker, session)
                self.assertEqual(denied.exception.code, 400)
                self.assertEqual(json.load(denied.exception)["error"], "Authentication failed.")
                second = json.loads(run(agent, [*cli, "request", name, *peer]).stdout)
                request, = post(origin, "/api/overview", {}, session)["pending"]
                self.assertEqual(request["factor"], "password+totp")
                with self.assertRaises(HTTPError) as denied:
                    post(origin, "/api/approve", {**credential, "id": second["id"],
                                                  "digest": request["digest"]}, session)
                self.assertEqual(denied.exception.code, 400)
                post(origin, "/api/deny", {"id": second["id"]}, session)
                final = json.loads(run(agent, [*cli, "status", second["id"], *peer]).stdout)
                self.assertEqual(final["state"], "denied")
                self.assertFalse(final["stdout"])
            finally:
                server.terminate()
                try:
                    server.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.communicate()
                    raise
