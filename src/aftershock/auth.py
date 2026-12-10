"""Dashboard accounts: password hashing, session tokens and login throttling.

Standard library only, following the OWASP Password Storage / Session Management cheat sheets
and NIST SP 800-63B rev 4:
- passwords: scrypt at OWASP's minimum (N=2^17, r=8, p=1), random salt per account; at least 15
  characters (single-factor), no composition rules, screened against common / context words
- sessions: 256-bit random tokens; only their SHA-256 is stored, so a copy of the database does
  not let anyone sign in; 30 min idle and 8 h absolute limits, enforced on the server
- sign-in: one generic error, equal timing for unknown accounts, throttling per client+account
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
import unicodedata

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
MIN_PASSWORD = 15   # NIST SP 800-63B rev 4: passwords that are the only factor SHALL be >= 15
MAX_PASSWORD = 1024
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1  # OWASP minimum: 128 MiB, ~0.3 s per check
_MAXMEM = 2**28
# Each check takes 128 MiB: cap how many run at once so a burst of sign-ins cannot exhaust memory.
_HASH_SLOTS = threading.BoundedSemaphore(4)
# The dashboard takes one of these without waiting before checking a password, and answers "busy"
# if none is free: sign-in floods then cannot tie up the server threads that serve every page.
LOGIN_SLOTS = threading.BoundedSemaphore(4)
SESSION_IDLE_MINUTES = 30
SESSION_MAX_HOURS = 8
# Dashboard roles, least to most access; each can do everything the ones before it can.
#   viewer:  read everything, download the rule pack and SARIF report
#   triager: also confirm / dismiss / reopen findings
#   admin:   also accept, retire and restore rules (what scans and CI enforce)
# Accounts are managed with the CLI only, so no dashboard role can create accounts or change roles.
ROLES = ("viewer", "triager", "admin")
COOKIE = "aftershock_session"
COOKIE_HTTPS = "__Host-aftershock_session"  # browser enforces Secure, Path=/, no Domain
# Common passwords of 15+ characters (shorter ones fail the length check anyway) plus words tied
# to this service; NIST asks for both. Compared case-insensitively against the whole password.
_COMMON = {
    "123456789012345", "1234567890123456", "12345678901234567890", "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm", "1q2w3e4r5t6y7u8i", "1qaz2wsx3edc4rfv",
    "passwordpassword", "password12345678", "password1234567", "iloveyouiloveyou", "aaaaaaaaaaaaaaa",
    "abcdefghijklmnop", "abcdefghijklmnopqrstuvwxyz", "letmeinletmein", "administrator123",
    "changemechangeme", "welcome123456789", "correcthorsebatterystaple", "correct horse battery staple",
}
_CONTEXT = ("aftershock", "semgrep", "dashboard", "password", "passwort", "letmein", "changeme")

# Compared against when the username does not exist, so a wrong name takes as long as a wrong
# password and response times do not reveal which accounts exist.
_DUMMY = None


def has_role(role: str | None, needed: str) -> bool:
    """True if `role` grants at least `needed`. Unknown roles grant nothing (fail closed)."""
    return role in ROLES and needed in ROLES and ROLES.index(role) >= ROLES.index(needed)


def check_username(name: str) -> str:
    name = (name or "").strip()
    if not USERNAME_RE.match(name):
        raise ValueError("username: 1-64 characters, letters, digits, '.', '_' or '-', starting with a letter or digit")
    return name


def _normalize(password: str) -> str:
    return unicodedata.normalize("NFKC", password)  # NIST: same password however it was typed


def check_password(password: str, username: str = "") -> str:
    """Raise ValueError (with a reason a person can act on) for a password that must not be used."""
    pw = _normalize(password or "")
    if len(pw) < MIN_PASSWORD:
        raise ValueError(f"password must be at least {MIN_PASSWORD} characters (a few words is fine)")
    if len(pw) > MAX_PASSWORD:
        raise ValueError(f"password must be at most {MAX_PASSWORD} characters")
    low = pw.lower()
    squeezed = re.sub(r"[\W_]+", "", low)
    if low in _COMMON or squeezed in _COMMON or len(set(low)) <= 2:
        raise ValueError("that password is too common or too repetitive; choose another")
    if username and username.lower() in low:
        raise ValueError("the password must not contain the username")
    if any(squeezed.startswith(w) and len(squeezed) - len(w) < 8 for w in _CONTEXT):
        raise ValueError("the password is too close to the name of this tool; choose another")
    return password


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    with _HASH_SLOTS:
        return hashlib.scrypt(_normalize(password).encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=dklen,
                              maxmem=max(_MAXMEM, 2 * 128 * r * n))


def needs_rehash(stored: str) -> bool:
    """True if the hash uses weaker settings than today's (upgrade it at the next sign-in)."""
    try:
        scheme, n, r, p, *_ = stored.split("$")
        return scheme != "scrypt" or (int(n), int(r), int(p)) < (SCRYPT_N, SCRYPT_R, SCRYPT_P)
    except ValueError:
        return True


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, 32)
    b64 = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str | None) -> bool:
    """Constant-time check. `stored` None (unknown user) still costs one scrypt run."""
    global _DUMMY
    if stored is None:
        if _DUMMY is None:
            _DUMMY = hash_password(secrets.token_hex(16))
        stored, password = _DUMMY, password + "\0"  # never matches
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        if not (2**10 <= int(n) <= 2**20 and 1 <= int(r) <= 32 and 1 <= int(p) <= 16):
            return False  # refuse settings that would make one check absurdly expensive
        actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p), len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def new_session_token() -> tuple[str, str]:
    """(token for the cookie, hash to store)."""
    token = secrets.token_urlsafe(32)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class LoginThrottle:
    """Slows down password guessing: after `limit` failures for a (client, username) pair, or 4x
    that from one client, within `window` seconds, further attempts are refused until the window
    passes. In memory: a restart clears it, which is fine for a local dashboard."""

    def __init__(self, limit: int = 5, window: int = 15 * 60):
        self.limit, self.window = limit, window
        self._fails: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.RLock()

    def _recent(self, key: tuple[str, str], now: float) -> list[float]:
        times = [t for t in self._fails.get(key, []) if now - t < self.window]
        if times:
            self._fails[key] = times
        else:
            self._fails.pop(key, None)
        return times

    def retry_after(self, client: str, username: str) -> int:
        """Seconds until another attempt is allowed (0 = allowed now)."""
        now = time.monotonic()
        with self._lock:
            pair = self._recent((client, username.lower()), now)
            per_client = self._recent((client, ""), now)
            waits = []
            if len(pair) >= self.limit:
                waits.append(self.window - (now - pair[-self.limit]))
            if len(per_client) >= self.limit * 4:
                waits.append(self.window - (now - per_client[-self.limit * 4]))
            return max(0, int(max(waits, default=0)) + (1 if waits else 0))

    def begin(self, client: str, username: str) -> int:
        """Check and record an attempt in one step (0 = go ahead). The attempt counts as a failure
        until succeeded() is called, so parallel guesses cannot all pass the check at once."""
        with self._lock:
            wait = self.retry_after(client, username)
            if not wait:
                self.failed(client, username)
            return wait

    def failed(self, client: str, username: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._fails.setdefault((client, username.lower()), []).append(now)
            self._fails.setdefault((client, ""), []).append(now)

    def cancel(self, client: str, username: str) -> None:
        """Forget the attempt begin() recorded when no password was checked (server busy)."""
        with self._lock:
            for key in ((client, username.lower()), (client, "")):
                if self._fails.get(key):
                    self._fails[key].pop()

    def succeeded(self, client: str, username: str) -> None:
        with self._lock:
            self._fails.pop((client, username.lower()), None)
            mine = self._fails.get((client, ""))
            if mine:
                mine.pop()  # the attempt begin() recorded was not a failure
