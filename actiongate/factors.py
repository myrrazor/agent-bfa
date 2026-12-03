"""Local approval factors. The broker owns attempt limits and TOTP replay state."""

import base64
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import time
from urllib.parse import quote, urlencode

from .pathsecurity import PathSecurityError, require_safe_acl


_PASSWORD_SCHEME = "scrypt-131072-8-1"
_PASSWORD_RECORD = re.compile(r"scrypt-131072-8-1\$([0-9a-f]{32})\$([0-9a-f]{64})")
_MAC_HELPER = Path("/Library/PrivilegedHelperTools/org.actiongate.biometric")
_LINUX_HELPER = Path("/opt/actiongate/libexec/fingerprint")


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**17, r=8, p=1,
                          dklen=32, maxmem=192 * 1024 * 1024)


def hash_password(password: str) -> str:
    """Create a versioned record for a distinct ActionGate passphrase."""
    if not isinstance(password, str) or not 15 <= len(password) <= 1024:
        raise ValueError("Use a passphrase between 15 and 1024 characters.")
    salt = secrets.token_bytes(16)
    digest = _derive(password, salt)
    return f"{_PASSWORD_SCHEME}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    if not isinstance(password, str) or not 15 <= len(password) <= 1024:
        return False
    if not isinstance(encoded, str):
        return False
    match = _PASSWORD_RECORD.fullmatch(encoded)
    if match is None:
        return False
    salt, expected = map(bytes.fromhex, match.groups())
    try:
        actual = _derive(password, salt)
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(actual, expected)


def new_totp_secret() -> str:
    """Return a 160-bit Base32 seed for SHA-1 authenticator applications."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp_uri(secret: str, account: str) -> str:
    """Construct an enrollment URI, itself a credential. Display privately."""
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
        raise ValueError("Invalid authenticator seed.")
    if not account or not account.isprintable() or ":" in account:
        raise ValueError("Use a printable account label without a colon.")
    label = "ActionGate:" + quote(account, safe="")
    query = urlencode({"secret": secret, "issuer": "ActionGate", "algorithm": "SHA1",
                       "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{query}"


def verify_totp(secret: str, code: str, last_counter: int = -1, *,
                now: float | None = None) -> int | None:
    """Return the counter to persist atomically with authorization on success."""
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    if not isinstance(secret, str) or not re.fullmatch(r"[A-Z2-7]{32}", secret):
        return None
    key = base64.b32decode(secret)
    current = int(time.time() if now is None else now) // 30
    matched = None
    for counter in range(max(0, current - 1, last_counter + 1), current + 2):
        digest = hmac.digest(key, counter.to_bytes(8, "big"), "sha1")
        offset = digest[-1] & 15
        number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
        if hmac.compare_digest(f"{number % 1_000_000:06d}", code):
            matched = counter
    return matched


def _trusted_helper(path: Path) -> bool:
    """Walk the fixed installation path without following symbolic links."""
    for directory in reversed(path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return False
        require_safe_acl(directory)
    info = path.lstat()
    require_safe_acl(path)
    return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID | 0o022)
            and bool(info.st_mode & 0o111))


def biometric_available() -> bool:
    """Report helper installation. The OS tests hardware and enrollment on use."""
    try:
        if sys.platform == "darwin":
            return _trusted_helper(_MAC_HELPER)
        if sys.platform == "linux" and _trusted_helper(_LINUX_HELPER):
            check = subprocess.run([str(_LINUX_HELPER), "--check"], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   env={}, cwd="/", timeout=5, check=False)
            return check.returncode == 0
        return False
    except (OSError, PathSecurityError, subprocess.TimeoutExpired):
        return False


def verify_biometric(reason: str) -> bool:
    """Initiate one native check after the operator reviews the pending action."""
    if not isinstance(reason, str) or not reason.strip() or not reason.isprintable():
        return False
    message = reason.encode("utf-8")
    if len(message) > 4096 or not biometric_available():
        return False
    # macOS renders the broker's reason in a native prompt. On Linux the
    # operator's CLI or localhost review panel is the transaction display.
    helper = _MAC_HELPER if sys.platform == "darwin" else _LINUX_HELPER
    try:
        result = subprocess.run(
            [str(helper)], input=message if sys.platform == "darwin" else b"", stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env={}, cwd="/", timeout=75, check=False,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
