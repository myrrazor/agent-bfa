import http.client
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from actiongate.web import create_server


class SampleStore:
    def __init__(self):
        self.saved = []
        self.approved = []
        self.proofs = []

    def policies(self):
        return []

    def pending(self):
        return []

    def capabilities(self):
        return {"totp": False, "biometric": False}

    def set_policy(self, *args, operator_proof):
        self._check(operator_proof)
        self.saved.append(args)

    def delete_policy(self, name, *, operator_proof):
        self._check(operator_proof)
        self.saved.append(name)

    def _check(self, proof):
        self.proofs.append(proof)
        if proof["password"] != "test gate password":
            raise ValueError("Authentication failed.")

    def approve(self, request_id, digest, password, code):
        self.approved.append((request_id, digest, password, code))
        return {"state": "succeeded"}


class WebTests(unittest.TestCase):
    def setUp(self):
        self.store = SampleStore()
        self.server, url = create_server(self.store)
        self.token = url.split("#key=")[1]
        self.session = {}
        self.worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.worker.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def call(self, path, obj=None, *, method="POST", headers=None):
        client = http.client.HTTPConnection(*self.server.server_address, timeout=2)
        default = {"Origin": self.server.origin, "Content-Type": "application/json"}
        if self.session:
            default.update({"Authorization": "Bearer " + self.session["session"],
                            "X-CSRF-Token": self.session["csrf"]})
        default.update(headers or {})
        try:
            client.request(method, path, json.dumps(obj or {}), default)
            response = client.getresponse()
            raw = response.read()
            content = json.loads(raw) if response.getheader("Content-Type") == "application/json" else raw
            return response.status, content, dict(response.getheaders())
        finally:
            client.close()

    def login(self):
        status, self.session, _ = self.call("/api/session", {"token": self.token})
        self.assertEqual(status, 200)

    def test_loopback_and_asset_headers(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for path in ["/", "/console.js", "/console.css"]:
            status, content, headers = self.call(path, method="GET")
            self.assertEqual(status, 200)
            self.assertNotIn(self.token.encode(), content)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(self.call("/api/overview", method="GET")[0], 404)

    def test_foreign_origin_host_and_missing_session(self):
        self.assertEqual(self.call("/api/overview")[0], 401)
        self.assertEqual(self.call("/api/session", {"token": self.token},
                                   headers={"Origin": "null"})[0], 403)
        self.assertEqual(self.call("/", method="GET",
                                   headers={"Host": "localhost.example"})[0], 403)
        self.login()
        self.assertEqual(self.call("/api/overview", headers={"Origin": "http://localhost:1234"})[0], 403)
        self.assertEqual(self.call("/api/overview", headers={"X-CSRF-Token": ""})[0], 403)
        self.assertEqual(self.call("/api/overview", headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.call("/api/overview")[0], 200)

    def test_expiry_and_rotation(self):
        self.server._bootstrap_until = 0
        self.assertEqual(self.call("/api/session", {"token": self.token})[0], 401)
        self.token = self.server.issue_link().split("#key=")[1]
        self.login()
        self.assertEqual(self.call("/api/session", {"token": self.token})[0], 401)
        self.server._session_until = 0
        self.assertEqual(self.call("/api/overview")[0], 401)

    def test_link_consumed_once_even_with_concurrent_clients(self):
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.call("/api/session", {"token": self.token})[0], range(2)))
        self.assertEqual(sorted(results), [200, 401])

    def test_shutdown_waits_for_inflight_execution(self):
        self.login()
        entered, release = threading.Event(), threading.Event()

        def execute(*args, **kwargs):
            entered.set()
            release.wait(2)
            return {"state": "succeeded"}

        self.store.approve = execute
        with ThreadPoolExecutor(2) as pool:
            running = pool.submit(self.call, "/api/approve", {"id": "r", "digest": "d"})
            self.assertTrue(entered.wait(1))
            self.server.shutdown()
            closing = pool.submit(self.server.server_close)
            try:
                with self.assertRaises(TimeoutError):
                    closing.result(timeout=0.05)
            finally:
                release.set()
            closing.result(timeout=1)
            self.assertEqual(running.result(timeout=1)[0], 200)

    def test_policy_requires_fresh_password_and_approval_carries_digest(self):
        self.login()
        rule = {"name": "hello", "description": "Print hello", "argv": ["/bin/echo", "hello"],
                "factor": "password"}
        self.assertEqual(self.call("/api/policy/save", dict(rule, password="test gate password"))[0], 400)
        self.assertEqual(self.call("/api/policy/save", dict(rule, password="test gate password", revision=False))[0], 400)
        rule["revision"] = None
        self.assertEqual(self.call("/api/policy/save", rule)[0], 400)
        self.assertEqual(self.call("/api/policy/save", dict(rule, password="wrong"))[0], 400)
        self.assertEqual(self.store.saved, [])
        self.assertEqual(self.call("/api/policy/save", dict(rule, password="test gate password",
                                                            code="012345", operator_proof=None))[0], 200)
        self.assertEqual(self.store.proofs[-1], {"password": "test gate password", "code": "012345", "revision": None})
        self.assertEqual(len(self.store.saved), 1)
        self.assertEqual(self.call("/api/policy/delete", {"name": "hello", "operator_proof": None})[0], 400)
        deletion = {"name": "hello", "password": "test gate password"}
        self.assertEqual(self.call("/api/policy/delete", dict(deletion, revision=None))[0], 400)
        revision = "a" * 32
        self.assertEqual(self.call("/api/policy/delete", dict(deletion, revision=revision))[0], 200)
        # Only the broker decides which factors are required for its current policy
        # set, and consumes the counter in the same transaction as the mutation.
        self.assertEqual(self.store.proofs[-1], {"password": "test gate password", "code": None, "revision": revision})
        self.assertEqual(self.call("/api/approve", {"id": "x", "password": "test"})[0], 400)
        self.assertEqual(self.store.approved, [])
        self.assertEqual(self.call("/api/approve", {"id": "x", "digest": "a", "password": "p", "code": "012345"})[0], 200)
        self.assertEqual(self.store.approved, [("x", "a", "p", "012345")])
