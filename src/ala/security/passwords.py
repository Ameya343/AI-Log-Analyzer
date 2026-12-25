"""Password hashing with scrypt (OWASP parameters) and a simple strength policy."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets

# OWASP Password Storage Cheat Sheet minimum for scrypt: N=2^17, r=8, p=1.
SCRYPT_N = int(os.environ.get("ALA_SCRYPT_N", str(2 ** 17)))
SCRYPT_R = 8
SCRYPT_P = 1
_MAXMEM = 512 * 1024 * 1024

_COMMON = {
    "password", "password1", "password123", "123456789012", "qwertyuiop12", "letmein12345", "welcome12345",
    "admin1234567", "changeme1234", "iloveyou1234", "p@ssw0rd1234", "passw0rd1234", "administrator",
}


def _encode(password: str) -> bytes:
    # surrogatepass: a password containing a lone surrogate (legal in JSON) must hash, not crash
    return password.encode("utf-8", "surrogatepass")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def hash_password(password: str, *, n: int | None = None) -> str:
    n = n or SCRYPT_N
    salt = os.urandom(16)
    dk = hashlib.scrypt(_encode(password), salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=_MAXMEM, dklen=32)
    return f"scrypt${n}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored or not stored.startswith("scrypt$"):
        # Still spend comparable time so a missing user is not distinguishable by timing.
        hashlib.scrypt(b"x", salt=b"0" * 16, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, maxmem=_MAXMEM, dklen=32)
        return False
    try:
        _, n, r, p, salt_b64, dk_b64 = stored.split("$")
        expected = base64.b64decode(dk_b64, validate=True)
        dk = hashlib.scrypt(_encode(password), salt=base64.b64decode(salt_b64, validate=True), n=int(n), r=int(r),
                            p=int(p), maxmem=_MAXMEM, dklen=32)
    except (ValueError, TypeError):     # includes binascii.Error: a corrupt stored hash is "no match"
        return False
    return hmac.compare_digest(dk, expected)


def needs_rehash(stored: str) -> bool:
    try:
        return int(stored.split("$")[1]) < SCRYPT_N
    except (IndexError, ValueError):
        return True


# What people reach for first. Attackers try these with digits, years and symbols around them before anything else.
_WORDS = sorted("""password passwort passw0rd contrasena motdepasse qwerty azerty welcome letmein iloveyou administrator admin
    login master dragon monkey football baseball superman batman sunshine princess shadow secret changeme changeit default
    temp test user guest root hello trustno1 whatever freedom summer winter spring autumn monday tuesday wednesday thursday
    friday saturday sunday january february march april june july august september october november december security
    company office computer internet""".split(), key=len, reverse=True)
_ROWS = [r for row in ("01234567890", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx3edc4rfv5tgb",
                       "qazwsxedcrfvtgb", "azertyuiop") for r in (row, row[::-1])]
_LEET = str.maketrans("013457@$!", "oieastasi")


def _unpredictable(password: str) -> str:
    """What is left of a password after taking away common words, keyboard runs, years and repetitions."""
    s, out, i = password.lower(), "", 0
    while i < len(s):
        n = 3
        while n <= len(s) - i and any(s[i:i + n] in r for r in _ROWS):
            n += 1
        if n > 3:
            i += n - 1
            out += " "
            continue
        out += s[i]
        i += 1
    out = re.sub(r"(?:19|20)\d\d", " ", out)
    for view in (lambda x: x, lambda x: x.translate(_LEET)):
        for w in _WORDS:
            while (at := view(out).find(w)) >= 0:
                out = out[:at] + " " + out[at + len(w):]
    out = re.sub(r"(.+?)\1{2,}", r"\1", out)
    return re.sub(r"[\W_]", "", out)


_CLEAR = "abcdefghjkmnpqrstuvwxyzACDEFGHJKLMNPQRTUVWXY2346789"      # nothing that looks like something else


def temporary_password(*, username: str = "", min_length: int = 12) -> str:
    """For an account an administrator creates or resets: easy to read out, 110 bits or more."""
    groups = max(4, -(-min_length // 5))
    while True:
        pw = "-".join("".join(secrets.choice(_CLEAR) for _ in range(5)) for _ in range(groups))
        if not policy_problems(pw, username=username, min_length=min_length):
            return pw


def policy_problems(password: str, *, username: str = "", min_length: int = 12) -> list[str]:
    problems = []
    if len(password) < min_length:
        problems.append(f"must be at least {min_length} characters")
    if password.lower() in _COMMON:
        problems.append("is a commonly used password")
    if len(set(password)) < 5:
        problems.append("has too few distinct characters")
    if len(password) <= 128 and not problems and len(_unpredictable(password)) < 6:
        problems.append("is easy to guess: common words, keyboard rows, years and repetitions do not count, so add "
                        "something of your own")
    if username and username.lower() in password.lower():
        problems.append("must not contain the username")
    return problems
