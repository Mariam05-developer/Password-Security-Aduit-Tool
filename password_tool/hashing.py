"""Password hashing and salting.

hash_password / verify_password show how passwords should be stored: a slow,
salted key-derivation function and a constant-time comparison.

fast_hash is deliberately INSECURE and exists only for the demonstration.

Stored formats (base64 fields):
    scrypt$<n>$<r>$<p>$<salt>$<hash>
    pbkdf2_sha256$<iterations>$<salt>$<hash>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

SALT_BYTES = 16
KEY_BYTES = 32

# Parameters follow the OWASP Password Storage Cheat Sheet.
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
PBKDF2_ITERATIONS = 600_000

# Upper limits so a tampered record cannot demand unbounded memory or CPU time.
MAX_SCRYPT_N = 2 ** 20
MAX_SCRYPT_R = 32
MAX_SCRYPT_P = 16
MAX_SCRYPT_MEMORY = 256 * 1024 * 1024
MAX_PBKDF2_ITERATIONS = 10_000_000

ALGORITHMS = ("scrypt", "pbkdf2_sha256")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
        maxmem=MAX_SCRYPT_MEMORY, dklen=KEY_BYTES,
    )


def _pbkdf2(password: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=KEY_BYTES,
    )


def hash_password(password: str, algorithm: str = "scrypt") -> str:
    """Return a self-describing record with a fresh random salt."""
    salt = secrets.token_bytes(SALT_BYTES)
    if algorithm == "scrypt":
        key = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(key)}"
    if algorithm == "pbkdf2_sha256":
        key = _pbkdf2(password, salt, PBKDF2_ITERATIONS)
        return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${_b64(salt)}${_b64(key)}"
    raise ValueError(f"Unsupported algorithm: {algorithm}")


def verify_password(password: str, record: str) -> bool:
    """Check a password against a record. Raises ValueError if it is malformed."""
    algorithm, *fields = record.strip().split("$")
    if algorithm == "scrypt" and len(fields) == 5:
        n, r, p = (int(value) for value in fields[:3])
        if not (1 < n <= MAX_SCRYPT_N and 0 < r <= MAX_SCRYPT_R
                and 0 < p <= MAX_SCRYPT_P):
            raise ValueError("scrypt parameters out of range")
        salt, expected = _unb64(fields[3]), _unb64(fields[4])
        _check_lengths(salt, expected)
        actual = _scrypt(password, salt, n, r, p)
    elif algorithm == "pbkdf2_sha256" and len(fields) == 3:
        iterations = int(fields[0])
        if not 0 < iterations <= MAX_PBKDF2_ITERATIONS:
            raise ValueError("PBKDF2 iteration count out of range")
        salt, expected = _unb64(fields[1]), _unb64(fields[2])
        _check_lengths(salt, expected)
        actual = _pbkdf2(password, salt, iterations)
    else:
        raise ValueError("Unrecognised hash record")
    # compare_digest takes the same time wherever the first difference is.
    return hmac.compare_digest(actual, expected)


def _check_lengths(salt: bytes, key: bytes) -> None:
    if not salt or len(key) != KEY_BYTES:
        raise ValueError("Salt or hash has the wrong length")


def fast_hash(password: str, salt: bytes = b"") -> str:
    """INSECURE for password storage: a single SHA-256. Demonstration only."""
    return hashlib.sha256(salt + password.encode("utf-8")).hexdigest()
