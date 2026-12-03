import base64
import stat
import subprocess
import types
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from actiongate import factors


class PasswordTests(unittest.TestCase):
    def test_salted_records_verify_only_correct_passphrase(self):
        password = "a local approval phrase with 🦉"
        record = factors.hash_password(password)
        self.assertNotEqual(record, factors.hash_password(password))
        self.assertTrue(factors.verify_password(password, record))
        self.assertFalse(factors.verify_password(password + "x", record))

    def test_invalid_inputs_fail_closed(self):
        for password in ("too short", "a" * 1025):
            with self.assertRaises(ValueError):
                factors.hash_password(password)
        self.assertFalse(factors.verify_password("a valid test phrase", "scrypt-999"))


class TotpTests(unittest.TestCase):
    # RFC 6238 Appendix B, SHA-1 seed and the six least-significant digits.
    seed = base64.b32encode(b"12345678901234567890").decode()

    def test_rfc_vectors(self):
        vectors = [(59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                   (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")]
        for timestamp, code in vectors:
            with self.subTest(timestamp=timestamp):
                self.assertEqual(factors.verify_totp(self.seed, code, now=timestamp),
                                 timestamp // 30)

    def test_window_and_consumed_counter(self):
        for timestamp in (0, 59, 89):
            self.assertEqual(factors.verify_totp(self.seed, "287082", now=timestamp), 1)
            self.assertIsNone(factors.verify_totp(self.seed, "287082", 1, now=timestamp))
        self.assertIsNone(factors.verify_totp(self.seed, "287082", now=90))

    def test_input_is_six_ascii_digits(self):
        for code in ("", "２８７０８２", " 287082", "287082\n", "1234567", 287082):
            self.assertIsNone(factors.verify_totp(self.seed, code, now=59))
        self.assertIsNone(factors.verify_totp("malformed!", "287082", now=59))

    def test_enrollment_uri_round_trip(self):
        seed = factors.new_totp_secret()
        self.assertEqual(len(base64.b32decode(seed)), 20)
        self.assertNotEqual(seed, factors.new_totp_secret())
        uri = urlsplit(factors.totp_uri(seed, "local operator/name?"))
        self.assertEqual((uri.scheme, uri.netloc), ("otpauth", "totp"))
        self.assertEqual(uri.path, "/ActionGate:local%20operator%2Fname%3F")
        self.assertEqual(parse_qs(uri.query)["secret"], [seed])


class BiometricTests(unittest.TestCase):
    def test_other_platform_cannot_invoke_helper(self):
        with patch.object(factors.sys, "platform", "freebsd"), patch.object(subprocess, "run") as run:
            self.assertFalse(factors.biometric_available())
            self.assertFalse(factors.verify_biometric("Review action"))
            run.assert_not_called()

    def test_missing_helper_and_unsafe_paths_fail_closed(self):
        directory = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        executable = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        bad_dir = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0)
        bad_file = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=501)
        link = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o755, st_uid=0)
        with patch.object(factors.sys, "platform", "darwin"), patch.object(factors, "require_safe_acl"):
            for entries in ([directory, bad_dir], [directory, link],
                            [directory] * 3 + [bad_file], [directory] * 3 + [link],
                            [FileNotFoundError()]):
                with self.subTest(entries=entries), patch.object(factors.Path, "lstat", side_effect=entries):
                    self.assertFalse(factors.biometric_available())
            with patch.object(factors.Path, "lstat", side_effect=[directory] * 3 + [executable]):
                self.assertTrue(factors.biometric_available())

    def test_prompt_must_succeed_for_current_request(self):
        with (patch.object(factors.sys, "platform", "darwin"),
              patch.object(factors, "biometric_available", return_value=True),
              patch.object(subprocess, "run") as run):
            reason = "Approve request 40 for the reports action"
            run.return_value.returncode = 0
            self.assertTrue(factors.verify_biometric(reason))
            self.assertEqual(run.call_args.args[0], [str(factors._MAC_HELPER)])
            self.assertEqual(run.call_args.kwargs["input"], reason.encode())
            self.assertEqual(run.call_args.kwargs["env"], {})
            run.return_value.returncode = 1
            self.assertFalse(factors.verify_biometric(reason))
            run.side_effect = subprocess.TimeoutExpired("helper", 75)
            self.assertFalse(factors.verify_biometric(reason))
            run.side_effect = PermissionError()
            self.assertFalse(factors.verify_biometric(reason))

    def test_mac_acl_failure_prevents_execution(self):
        with (patch.object(factors.sys, "platform", "darwin"),
              patch.object(factors.Path, "lstat", return_value=types.SimpleNamespace(
                  st_mode=stat.S_IFDIR | 0o755, st_uid=0)),
              patch.object(factors, "require_safe_acl", side_effect=factors.PathSecurityError("ACL")),
              patch.object(subprocess, "run") as run):
            self.assertFalse(factors.verify_biometric("Review action"))
            run.assert_not_called()

    def test_linux_authentication_rechecks_config_and_honors_sensor_failure(self):
        with (patch.object(factors.sys, "platform", "linux"),
              patch.object(factors, "_trusted_helper", return_value=True) as trusted,
              patch.object(subprocess, "run") as run):
            run.side_effect = [types.SimpleNamespace(returncode=0), types.SimpleNamespace(returncode=1)]
            self.assertFalse(factors.verify_biometric("Approve request 41"))
            trusted.assert_called_once_with(factors._LINUX_HELPER)
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [[str(factors._LINUX_HELPER), "--check"], [str(factors._LINUX_HELPER)]])
            self.assertEqual(run.call_args.kwargs["input"], b"")

    def test_linux_invalid_service_cannot_start_scan(self):
        with (patch.object(factors.sys, "platform", "linux"),
              patch.object(factors, "_trusted_helper", return_value=True),
              patch.object(subprocess, "run") as run):
            run.return_value.returncode = 1
            self.assertFalse(factors.verify_biometric("Approve request 42"))
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0], [str(factors._LINUX_HELPER), "--check"])

    def test_missing_or_unprintable_action_cannot_prompt(self):
        with patch.object(subprocess, "run") as run:
            for reason in ("", "   ", "action\nforge", "action\u202ehidden", "a" * 4097):
                self.assertFalse(factors.verify_biometric(reason))
            run.assert_not_called()
