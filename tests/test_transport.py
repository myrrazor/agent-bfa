import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import unittest
from unittest.mock import patch

from actiongate.transport import AgentClient, AgentServer, TransportError


class MemoryStore:
    def __init__(self):
        self.names = []
        self.record = {
            "id": "example-id", "name": "report", "state": "pending", "digest": "private",
            "argv": ["/usr/bin/true"], "factor": "password", "stdout": "", "stderr": "",
        }

    def submit(self, name):
        self.names.append(name)
        return self.record

    def get(self, request_id):
        if request_id != self.record["id"]:
            raise ValueError("Request not found.")
        return self.record


class TransportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.path = self.directory / "agent.sock"
        self.store = MemoryStore()
        self.uid = os.geteuid()

    def server(self):
        return AgentServer(self.store, self.path, agent_uid=self.uid, development=True)

    def send(self, data):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2)
            conn.connect(str(self.path))
            conn.sendall(data)
            return json.loads(conn.makefile("rb").readline())

    def test_review_is_operator_only(self):
        with self.server():
            client = AgentClient(self.path, broker_uid=self.uid)
            request = client.submit("report")
            self.assertEqual(self.store.names, ["report"])
            self.assertEqual(client.get(request["id"]), request)
            self.assertEqual(set(request), {"id", "name", "state", "stdout", "stderr"})
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            with self.assertRaisesRegex(TransportError, "not found"):
                client.get("missing-id")
        self.assertFalse(self.path.exists())

    def test_development_requires_explicit_opt_in(self):
        with self.assertRaisesRegex(TransportError, "development mode"):
            AgentServer(self.store, self.path, agent_uid=self.uid)

    def test_wrong_peer_cannot_submit(self):
        # Real kernel credentials are observed and compared with a different configured UID.
        foreign_uid = next(n for n in range(1001, 1010) if n not in (self.uid, os.stat("/").st_uid))
        with AgentServer(self.store, self.path, agent_uid=foreign_uid):
            with self.assertRaisesRegex(TransportError, "UID is not allowed|reset by peer|Broken pipe"):
                AgentClient(self.path).submit("report")
            self.assertEqual(self.store.names, [])
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o660)

    def test_agent_may_only_submit_name_or_read_status(self):
        invalid = [
            {"op": "approve", "id": "example-id"},
            {"op": "submit", "name": "report", "argv": ["/usr/bin/true"]},
            {"op": "submit", "name": ["report"]},
            ["submit", "report"],
        ]
        with self.server():
            for value in invalid:
                reply = self.send(json.dumps(value).encode() + b"\n")
                self.assertFalse(reply["ok"])
            reply = self.send(b" " * 4096 + b"\n")
            self.assertFalse(reply["ok"])
        self.assertEqual(self.store.names, [])

    def test_server_identity_pinned(self):
        with self.server(), patch("actiongate.transport._peer_uid", return_value=self.uid + 1):
            with self.assertRaisesRegex(TransportError, "Unexpected broker UID"):
                AgentClient(self.path, broker_uid=self.uid).get("example-id")

    def test_another_start_cannot_disrupt_server(self):
        with self.server():
            with self.assertRaisesRegex(TransportError, "Another broker"):
                self.server().start()
            self.assertEqual(AgentClient(self.path).get("example-id")["state"], "pending")

    def test_socket_path_cannot_replace_file_or_live_socket(self):
        self.path.write_text("operator file")
        with self.assertRaisesRegex(TransportError, "unexpected file"):
            self.server().start()
        self.assertEqual(self.path.read_text(), "operator file")
        self.path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other:
            other.bind(str(self.path))
            other.listen()
            with self.assertRaisesRegex(TransportError, "Another service"):
                self.server().start()
        # The abandoned socket from a now-closed listener can be reclaimed.
        with self.server():
            self.assertEqual(AgentClient(self.path).submit("report")["id"], "example-id")

    def test_socket_directory_integrity(self):
        with self.assertRaises(TransportError):
            AgentServer(self.store, "relative.sock", agent_uid=self.uid, development=True)
        self.directory.chmod(0o777)
        with self.assertRaisesRegex(TransportError, "writable"):
            self.server().start()
        self.directory.chmod(0o700)
        secure = self.directory / "secure"
        secure.mkdir(mode=0o700)
        link = self.directory / "alias"
        link.symlink_to(secure, target_is_directory=True)
        self.path = link / "agent.sock"
        with self.assertRaisesRegex(TransportError, "symbolic link"):
            self.server().start()
        self.assertFalse((secure / "agent.sock").exists())


if __name__ == "__main__":
    unittest.main()
