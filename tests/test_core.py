"""State machine, operator credentials, and execution invariants."""
import concurrent.futures
import contextlib
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from actiongate import core, factors
from actiongate.core import GateError, Store


class StoreTests(unittest.TestCase):
    PASSWORD = "fresh fixture passphrase"

    @classmethod
    def setUpClass(cls):
        cls.encoded = factors.hash_password(cls.PASSWORD)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = Store(self.root / "private")
        with patch.object(factors, "hash_password", return_value=self.encoded):
            self.store.initialize(self.PASSWORD)
        self.echo = str(Path(shutil.which("echo")).resolve())
        self.argv = [self.echo, "fixed", "a b", "$(literal)"]
        self.store.set_policy("echo", "Print literal arguments", self.argv, "password")

    def submit(self):
        return self.store.submit("echo")

    def approve(self, row, **kwargs):
        return self.store.approve(row["id"], row["digest"], password=self.PASSWORD, **kwargs)

    def test_literal_argv_once_and_bound_digest(self):
        req, other = self.submit(), self.submit()
        self.assertEqual(req["argv"], self.argv)
        self.assertNotEqual(req["digest"], other["digest"])
        with self.assertRaises(GateError):
            self.store.approve(req["id"], other["digest"], password=self.PASSWORD)
        result = self.approve(req)
        self.assertEqual((result["state"], result["stdout"]), ("succeeded", "fixed a b $(literal)\n"))
        with self.assertRaises(GateError):
            self.approve(req)

    def test_denial_expiration_and_policy_edit_revoke(self):
        denied = self.submit()
        self.assertEqual(self.store.deny(denied["id"])["state"], "denied")
        with patch.object(core, "REQUEST_TTL", -1):
            expired = self.submit()
        self.assertEqual(self.store.get(expired["id"])["state"], "expired")
        req = self.submit()
        self.store.set_policy("echo", "", [self.echo, "modified"], "password")
        self.assertEqual(self.store.get(req["id"])["state"], "revoked")
        next_req = self.submit()
        self.store.delete_policy("echo")
        self.assertEqual(self.store.get(next_req["id"])["state"], "revoked")
        for stale in (denied, expired, req, next_req):
            with self.assertRaises(GateError):
                self.approve(stale)

    def test_concurrent_approval_executes_once(self):
        row = self.submit()
        barrier = threading.Barrier(2)

        def approve():
            barrier.wait()
            try:
                return self.approve(row)["state"]
            except GateError:
                return "refused"

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(approve) for _ in range(2)]
            self.assertCountEqual([f.result() for f in outcomes], ["refused", "succeeded"])

    def test_failures_throttle_across_restarts(self):
        row = self.submit()
        for _ in range(5):
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.approve(row["id"], row["digest"], password="short")
        reopened = Store(self.store.state_dir)
        with self.assertRaisesRegex(GateError, "temporarily locked"):
            reopened.approve(row["id"], row["digest"], password=self.PASSWORD)
        self.assertEqual(reopened.get(row["id"])["state"], "pending")

    def test_otp_consumption_is_atomic_across_requests(self):
        seed = self.store.begin_totp(self.PASSWORD)
        self.assertFalse(self.store.capabilities()["totp"])
        checked = []
        def counter(_secret, value, last_counter=-1):
            checked.append(last_counter)
            candidate = int(value)
            return candidate if candidate > last_counter else None
        with patch.object(factors, "verify_totp", side_effect=counter):
            self.store.confirm_totp(seed, "100001")
            self.store.set_policy("echo", "", self.argv, "password+totp")
            first, second = self.submit(), self.submit()
            with self.assertRaises(GateError):
                self.approve(first, code="100001")
            self.assertEqual(self.approve(first, code="100002")["state"], "succeeded")
            with self.assertRaises(GateError):
                self.approve(second, code="100002")
            self.assertEqual(self.store.get(second["id"])["state"], "pending")
        self.assertEqual(checked, [-1, 100001, 100001, 100002])

    def proof(self, name, code=None):
        revision = next((r["revision"] for r in self.store.policies() if r["name"] == name), None)
        return {"password": self.PASSWORD, "code": code, "revision": revision}

    def test_dashboard_rejects_stale_displayed_revision_before_authentication(self):
        stale = self.proof("echo")
        self.store.set_policy("echo", "", [self.echo, "new"], "password")
        with patch.object(factors, "verify_password") as verify:
            with self.assertRaisesRegex(GateError, "Refresh"):
                self.store.delete_policy("echo", operator_proof=stale)
            with self.assertRaisesRegex(GateError, "Refresh"):
                self.store.set_policy("echo", "", self.argv, "password", operator_proof=self.proof("new"))
            with self.assertRaisesRegex(GateError, "Refresh"):
                self.store.set_policy("new", "", self.argv, "password", operator_proof={"password": self.PASSWORD})
            verify.assert_not_called()
        self.assertEqual(self.store.policies()[0]["argv"], [self.echo, "new"])

    def test_dashboard_policy_edits_require_enrolled_code_for_every_name(self):
        seed = self.store.begin_totp(self.PASSWORD)
        def counter(_seed, code, last=-1):
            if code and int(code) > last:
                return int(code)
            return None
        with patch.object(factors, "verify_totp", side_effect=counter):
            self.store.confirm_totp(seed, "123455")
            self.store.set_policy("echo", "", self.argv, "password+totp")
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.set_policy("alias", "", self.argv, "password", operator_proof=self.proof("alias"))
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.set_policy("echo", "", self.argv, "password", operator_proof=self.proof("echo"))
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.delete_policy("echo", operator_proof=self.proof("echo"))
            self.assertEqual(self.store.policies()[0]["factor"], "password+totp")
            self.store.set_policy("alias", "", self.argv, "password", operator_proof=self.proof("alias", "123456"))
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.delete_policy("alias", operator_proof=self.proof("alias", "123456"))
            self.store.delete_policy("alias", operator_proof=self.proof("alias", "123457"))

    def test_dashboard_biometrics_protect_alias_downgrade_delete_and_first_rule(self):
        with (patch.object(factors, "biometric_available", return_value=True),
              patch.object(factors, "verify_biometric", return_value=False) as native):
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.set_policy("new", "", self.argv, "biometric", operator_proof=self.proof("new"))
            self.store.set_policy("echo", "", self.argv, "biometric")
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.set_policy("alias", "", self.argv, "password", operator_proof=self.proof("alias"))
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.set_policy("echo", "", self.argv, "password", operator_proof=self.proof("echo"))
            with self.assertRaisesRegex(GateError, "Authentication failed"):
                self.store.delete_policy("echo", operator_proof=self.proof("echo"))
            self.assertEqual(len(self.store.policies()), 1)
            self.assertEqual(self.store.policies()[0]["factor"], "biometric")
            self.assertIn("Delete rule echo (biometric)", native.call_args.args[0])
            self.assertIn("$(literal)", native.call_args.args[0])

    def test_dashboard_rechecks_new_biometric_requirement(self):
        @contextlib.contextmanager
        def another_operator_changes_policy(reason):
            self.assertIsNone(reason)
            self.store.set_policy("strong", "", self.argv, "biometric")
            yield True
        with (patch.object(factors, "biometric_available", return_value=True),
              patch.object(self.store, "_native_decision", side_effect=another_operator_changes_policy)):
            with self.assertRaisesRegex(GateError, "requirements changed"):
                self.store.delete_policy("echo", operator_proof=self.proof("echo"))
        self.assertCountEqual([r["name"] for r in self.store.policies()], ["echo", "strong"])

    def test_dashboard_does_not_overwrite_concurrent_rule_edit(self):
        with patch.object(factors, "biometric_available", return_value=True):
            self.store.set_policy("echo", "", self.argv, "biometric")
        def edit_during_prompt(_reason):
            self.store.set_policy("echo", "", [self.echo, "new definition"], "password")
            return True
        with patch.object(factors, "verify_biometric", side_effect=edit_during_prompt):
            with self.assertRaisesRegex(GateError, "requirements changed"):
                self.store.delete_policy("echo", operator_proof=self.proof("echo"))
        self.assertEqual(self.store.policies()[0]["argv"], [self.echo, "new definition"])

    def test_native_prompt_is_exclusive_across_operator_clients(self):
        with patch.object(factors, "biometric_available", return_value=True):
            self.store.set_policy("echo", "", self.argv, "biometric")
        first, second = self.submit(), self.submit()
        other_store = Store(self.store.state_dir)
        def prompt(_reason):
            with self.assertRaisesRegex(GateError, "biometric approval is active"):
                other_store.approve(second["id"], second["digest"])
            return True
        with patch.object(factors, "verify_biometric", side_effect=prompt):
            self.assertEqual(self.approve(first)["state"], "succeeded")
        self.assertEqual(self.store.get(second["id"])["state"], "pending")

    def test_native_auth_rechecks_policy_and_denial(self):
        with patch.object(factors, "biometric_available", return_value=True):
            self.store.set_policy("echo", "", self.argv, "biometric")
        row = self.submit()
        def cancel(_reason):
            self.store.deny(row["id"])
            return True
        with patch.object(factors, "verify_biometric", side_effect=cancel):
            with self.assertRaises(GateError):
                self.store.approve(row["id"], row["digest"])
        self.assertEqual(self.store.get(row["id"])["state"], "denied")

    def test_no_factor_downgrade(self):
        with self.assertRaises(GateError):
            self.store.set_policy("echo", "", self.argv, "password+totp")
        with patch.object(factors, "biometric_available", return_value=False):
            with self.assertRaises(GateError):
                self.store.set_policy("echo", "", self.argv, "biometric")
        self.assertEqual(self.store.policies()[0]["factor"], "password")
        with patch.object(factors, "biometric_available", return_value=True):
            self.store.set_policy("echo", "", self.argv, "biometric")
        with patch.object(factors, "verify_biometric", return_value=False):
            with self.assertRaises(GateError):
                self.approve(self.submit())

    def test_interrupted_wait_leaves_no_reusable_approval(self):
        row = self.submit()
        with patch.object(core, "_run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.approve(row)
        self.assertEqual(self.store.get(row["id"])["state"], "interrupted")
        with self.assertRaises(GateError):
            self.approve(row)

    def test_recover_records_unknown_outcome_without_rerun(self):
        row = self.submit()
        with contextlib.closing(sqlite3.connect(self.store.database)) as db, db:
            db.execute("UPDATE requests SET state='running' WHERE id=?", (row["id"],))
        self.store.recover()
        self.assertEqual(self.store.get(row["id"])["state"], "interrupted")
        with self.assertRaises(GateError):
            self.approve(row)

    def test_reject_changed_binary_and_unsafe_path(self):
        target = self.root / "echo"
        # copy2 applies macOS file flags from the system binary and raises EPERM.
        shutil.copy(self.echo, target)
        self.store.set_policy("echo", "", [str(target)], "password")
        row = self.submit()
        mode = target.stat().st_mode & 0o777
        changed = 0o500 if mode == 0o700 else 0o700
        self.assertNotEqual(mode, changed)
        size = target.stat().st_size
        target.chmod(changed)
        self.assertEqual(target.stat().st_size, size)
        with self.assertRaisesRegex(GateError, "Executable changed"):
            self.approve(row)
        target.chmod(0o777)
        with self.assertRaises(GateError):
            self.store.set_policy("echo", "", [str(target)], "password")
        with self.assertRaises(GateError):
            self.store.set_policy("bad", "", ["echo"], "password")
        with self.assertRaises(GateError):
            self.store.set_policy("bad", "", [self.echo, "\x1b[1m"], "password")

    def test_reject_changed_binary_content(self):
        target = self.root / "echo-content"
        shutil.copy(self.echo, target)
        self.store.set_policy("echo", "", [str(target)], "password")
        row = self.submit()
        target.write_bytes(target.read_bytes() + b"\n")
        with self.assertRaisesRegex(GateError, "Executable changed"):
            self.approve(row)

    def test_reject_weak_db_and_state_permissions(self):
        self.store.database.chmod(0o644)
        with self.assertRaises(GateError):
            Store(self.store.state_dir)
        self.store.database.chmod(0o600)
        self.store.state_dir.chmod(0o755)
        with self.assertRaises(GateError):
            Store(self.store.state_dir)

    def test_queue_bound(self):
        with patch.object(core, "MAX_PENDING", 1):
            req = self.submit()
            with self.assertRaises(GateError):
                self.submit()
            self.store.deny(req["id"])
            self.assertEqual(self.submit()["state"], "pending")

    def test_only_sanitized_environment_is_inherited(self):
        tool = str(Path(shutil.which("env")).resolve())
        self.store.set_policy("env", "", [tool], "password")
        with patch.dict(os.environ, {"ACTIONGATE_TEST_SECRET": "leak"}):
            output = self.approve(self.store.submit("env"))["stdout"]
        self.assertEqual(set(output.splitlines()), {"PATH=/usr/bin:/bin", "LANG=C"})

    def test_runner_truncates_and_times_out(self):
        result = core._run([sys.executable, "-c", "print('x'*100000)"])
        self.assertEqual(result[0], "succeeded")
        self.assertTrue(result[2].endswith("[output truncated]"))
        self.assertLess(len(result[2]), core.MAX_OUTPUT + 30)
        with patch.object(core, "RUN_TIMEOUT", 0.1):
            result = core._run([sys.executable, "-c", "import time; time.sleep(20)"])
        self.assertEqual(result[0], "failed")
        self.assertIn("timed out", result[3])
