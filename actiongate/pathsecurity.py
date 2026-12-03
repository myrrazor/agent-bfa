"""Ownership and ACL checks for protected local filesystem objects."""

import ctypes
import errno
from functools import lru_cache
import os
from pathlib import Path
import sys


class PathSecurityError(ValueError):
    """Filesystem access cannot be bounded using the expected permission model."""


def trusted_system_uids():
    """Root and, inside a Linux user namespace, proven unmapped root ownership."""
    owners = {0}
    if sys.platform.startswith("linux"):
        try:
            overflow = int(Path("/proc/sys/kernel/overflowuid").read_text())
            mapping = Path("/proc/self/uid_map").read_text().splitlines()
            ranges = [(int(row.split()[0]), int(row.split()[2])) for row in mapping]
            if (os.stat("/").st_uid == overflow and ranges
                    and all(not start <= overflow < start + size for start, size in ranges)):
                owners.add(overflow)
        except (OSError, ValueError, IndexError):
            pass
    return owners


@lru_cache(maxsize=1)
def _acl_library():
    # Use Darwin's public sys/acl.h ABI. ACL data stays in libSystem and is
    # released with acl_free; names and command output never need parsing.
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
        lib.acl_get_link_np.restype = ctypes.c_void_p
        lib.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        lib.acl_get_entry.restype = ctypes.c_int
        lib.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        lib.acl_get_tag_type.restype = ctypes.c_int
        lib.acl_free.argtypes = [ctypes.c_void_p]
        lib.acl_free.restype = ctypes.c_int
    except (AttributeError, OSError) as exc:
        raise PathSecurityError("Cannot load the macOS ACL inspection API.") from exc
    return lib


def require_safe_acl(path):
    """Check one existing path without following its final component.

    Call alongside ordinary owner, mode and symlink checks on each protected
    component. Linux POSIX access ACL grants are bounded by the group mode
    bits. macOS extended allow entries can grant access beyond those bits.
    """
    if sys.platform != "darwin":
        return
    lib = _acl_library()
    ctypes.set_errno(0)
    acl = lib.acl_get_link_np(os.fsencode(path), 0x100)  # ACL_TYPE_EXTENDED
    if not acl:
        if ctypes.get_errno() == errno.ENOENT:
            # acl_get_link_np also reports ENOENT for a missing FILESEC_ACL.
            # Confirm existence to distinguish this from a missing path.
            try:
                os.lstat(path)
            except OSError as exc:
                raise PathSecurityError("Protected path disappeared during ACL verification.") from exc
            return
        raise PathSecurityError(f"Cannot read macOS ACL for {path!s}.")
    try:
        entry = ctypes.c_void_p()
        tag = ctypes.c_int()
        selector = 0  # ACL_FIRST_ENTRY
        while True:
            ctypes.set_errno(0)
            if lib.acl_get_entry(acl, selector, ctypes.byref(entry)) != 0:
                # Darwin returns EINVAL at the end of a valid ACL's iterator.
                if ctypes.get_errno() == errno.EINVAL:
                    return
                raise PathSecurityError(f"Cannot enumerate macOS ACL for {path!s}.")
            if lib.acl_get_tag_type(entry, ctypes.byref(tag)) != 0:
                raise PathSecurityError(f"Cannot identify macOS ACL entry for {path!s}.")
            if tag.value != 2:  # ACL_EXTENDED_DENY
                raise PathSecurityError(f"Protected path has a macOS ACL grant or unknown entry: {path!s}")
            selector = -1  # ACL_NEXT_ENTRY
    finally:
        lib.acl_free(acl)
