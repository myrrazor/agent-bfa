import ctypes
import errno
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from actiongate.pathsecurity import PathSecurityError, require_safe_acl


class MockACL:
    """Small fixture for Darwin's zero-success ACL iterator convention."""

    def __init__(self, tags, *, read_errno=None, end_errno=errno.EINVAL):
        self.tags = tags
        self.read_errno = read_errno
        self.end_errno = end_errno
        self.cursor = 0
        self.freed = False

    def acl_get_link_np(self, path, acl_type):
        assert acl_type == 0x100
        if self.read_errno:
            ctypes.set_errno(self.read_errno)
            return None
        return 42

    def acl_get_entry(self, acl, selector, entry):
        assert acl == 42
        assert selector == (0 if self.cursor == 0 else -1)
        if self.cursor == len(self.tags):
            ctypes.set_errno(self.end_errno)
            return -1
        self.cursor += 1
        ctypes.cast(entry, ctypes.POINTER(ctypes.c_void_p))[0] = self.cursor
        return 0

    def acl_get_tag_type(self, entry, tag):
        ctypes.cast(tag, ctypes.POINTER(ctypes.c_int))[0] = self.tags[entry.value - 1]
        return 0

    def acl_free(self, acl):
        assert acl == 42
        self.freed = True


class ACLTests(unittest.TestCase):
    def check(self, mock):
        with patch("actiongate.pathsecurity.sys.platform", "darwin"), \
             patch("actiongate.pathsecurity._acl_library", return_value=mock):
            require_safe_acl(__file__)

    def test_deny_only_and_empty_are_allowed(self):
        for tags in ([], [2, 2]):
            mock = MockACL(tags)
            self.check(mock)
            self.assertTrue(mock.freed)
        self.check(MockACL([], read_errno=errno.ENOENT))

    def test_grants_and_unknown_tags_are_rejected(self):
        for tags in ([1], [2, 1], [72]):
            mock = MockACL(tags)
            with self.assertRaisesRegex(PathSecurityError, "ACL grant or unknown entry"):
                self.check(mock)
            self.assertTrue(mock.freed)

    def test_unreadable_acl_is_rejected(self):
        with self.assertRaisesRegex(PathSecurityError, "Cannot read"):
            self.check(MockACL([], read_errno=errno.EACCES))
        with self.assertRaisesRegex(PathSecurityError, "Cannot enumerate"):
            self.check(MockACL([], end_errno=errno.EIO))

    @unittest.skipUnless(sys.platform == "darwin", "requires native Darwin ACLs")
    def test_native_empty_deny_and_allow_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "test-file"
            path.touch(mode=0o600)
            subprocess.run(["/bin/chmod", "-N", str(path)], check=True)
            require_safe_acl(path)
            subprocess.run(["/bin/chmod", "+a", "everyone deny execute", str(path)], check=True)
            require_safe_acl(path)
            subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(path)], check=True)
            with self.assertRaisesRegex(PathSecurityError, "ACL grant"):
                require_safe_acl(path)


if __name__ == "__main__":
    unittest.main()
