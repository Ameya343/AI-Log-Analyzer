"""Encryption at rest for login data, built to stay safe against a future quantum computer.

What is protected, and how:

* **Passwords** are never stored, not even encrypted: only a salted scrypt hash is (``security.passwords``),
  because a password that can be decrypted can be stolen. The hash is then encrypted like the other fields, so
  a copied database cannot be attacked with password guessing either.
* **Each account** has its own random 256-bit data key. Username, e-mail, password hash and MFA secret are
  encrypted with it (AES-256-GCM), each bound to its account and field, so values cannot be swapped around.
* **The data key** is wrapped with a *hybrid* key encapsulation: ML-KEM-1024 (FIPS 203, post-quantum, security
  category 5) together with X25519 (classical). Both shared secrets go into one HKDF-SHA-512, so an attacker
  must break both. A flaw in the newer algorithm alone, or a quantum computer alone, is not enough.
* **Lookups** ("is there a user called alice?") use a keyed HMAC-SHA-256 index, not the name itself.
* **Login names in other tables** (audit actor, assignee, "created by") are encrypted with AES-256-SIV, which is
  deterministic, so equality queries still work. Records that quote names (audit details, changes, reports)
  are encrypted with AES-256-GCM.

Symmetric keys here are 256 bits. The best known quantum attack on those (Grover) still leaves 128-bit strength,
so AES-256, HMAC-SHA-256 and HKDF are quantum-resistant as they are. All keys derive from the ALA master key:
whoever has both the database and the master key can read everything, so keep them apart.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import unicodedata
from typing import Any

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..util.text import scrub_surrogates
from .crypto import CryptoError, KeyManager, b64d_exact

log = logging.getLogger("ala.vault")

KEM = "ML-KEM-1024 + X25519"
CIPHER = "AES-256-GCM"
UNREADABLE = "[unreadable: altered or encrypted with another master key]"
_WRAP, _FIELD, _NAME, _DOC = "pqh1.", "f1.", "n1.", "d1."
_SALT = b"ala-hybrid-x25519-mlkem1024-v1"
_X_LEN, _CT_LEN = 32, 1568


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    try:
        return b64d_exact(s)
    except (ValueError, TypeError) as exc:
        raise CryptoError("malformed ciphertext") from exc


def canonical_name(value: str) -> str:
    """The form under which two spellings are the same login: Unicode-normalised, case-insensitive, trimmed."""
    return unicodedata.normalize("NFKC", value).strip().casefold()


class HybridKEM:
    """Wraps 32-byte keys to a public key; both ML-KEM-1024 and X25519 must be broken to unwrap one."""

    def __init__(self, x25519_seed: bytes, mlkem_seed: bytes) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
            self._m = MLKEM1024PrivateKey.from_seed_bytes(mlkem_seed)
        except (ImportError, UnsupportedAlgorithm) as exc:
            raise CryptoError("post-quantum encryption (ML-KEM) is not available: install the `cryptography` "
                              "package version 50 or newer from PyPI") from exc
        self._x = X25519PrivateKey.from_private_bytes(x25519_seed)
        self._m_pub = self._m.public_key()
        self._x_pub = self._x.public_key()
        self._x_pub_raw = self._raw(self._x_pub)
        self._pubs = self._x_pub_raw + self._m_pub.public_bytes_raw()
        self.key_id = hashlib.sha256(self._pubs).hexdigest()[:16]

    @staticmethod
    def _raw(k: X25519PublicKey) -> bytes:
        return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    def _kek(self, ss_m: bytes, ss_x: bytes, eph: bytes, ct: bytes, context: bytes) -> bytes:
        # the transcript (both ciphertexts and both public keys) is bound in, as in the LAMPS composite KEMs
        transcript = hashlib.sha512(eph + ct + self._pubs).digest()
        return HKDF(algorithm=hashes.SHA512(), length=32, salt=_SALT, info=transcript + context).derive(ss_m + ss_x)

    def wrap(self, key: bytes, context: bytes) -> str:
        eph = X25519PrivateKey.generate()
        ss_x = eph.exchange(self._x_pub)
        ss_m, ct = self._m_pub.encapsulate()
        eph_raw = self._raw(eph.public_key())
        # the wrapping key is used exactly once, so a fixed nonce is safe here (as in HPKE's first message)
        sealed = AESGCM(self._kek(ss_m, ss_x, eph_raw, ct, context)).encrypt(b"\0" * 12, key, context)
        return f"{_WRAP}{self.key_id}.{_b64e(eph_raw + ct + sealed)}"

    def unwrap(self, token: str, context: bytes) -> bytes:
        if not isinstance(token, str) or not token.startswith(_WRAP) or token.count(".") != 2:
            raise CryptoError("unknown key format")
        _, kid, body = token.split(".", 2)
        if kid != self.key_id:
            raise CryptoError("this account was encrypted with another master key")
        blob = _b64d(body)
        if len(blob) != _X_LEN + _CT_LEN + 48:
            raise CryptoError("wrapped key has the wrong length")
        eph, ct, sealed = blob[:_X_LEN], blob[_X_LEN:_X_LEN + _CT_LEN], blob[_X_LEN + _CT_LEN:]
        try:
            ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(eph))
            ss_m = self._m.decapsulate(ct)
            return AESGCM(self._kek(ss_m, ss_x, eph, ct, context)).decrypt(b"\0" * 12, sealed, context)
        except (InvalidTag, ValueError) as exc:
            raise CryptoError("account key failed authentication (tampered or moved)") from exc


class Vault:
    """Seals account records and login names for the store. Built once per process from the master key."""

    def __init__(self, keys: KeyManager) -> None:
        self.kem = HybridKEM(keys.derive("_accounts", "x25519"), keys.derive("_accounts", "mlkem1024", 64))
        self._index_key = keys.derive("_accounts", "blind-index")
        self._keys = keys
        self._siv = AESSIV(keys.derive("_accounts", "names-siv", 64))      # 64 bytes: AES-256-SIV
        self._doc = AESGCM(keys.derive("_accounts", "documents"))

    @property
    def key_id(self) -> str:
        return self.kem.key_id

    # ------------------------------------------------------------- account records
    @staticmethod
    def _context(tenant: str, account_id: str) -> bytes:
        return json.dumps(["ala-account", tenant, account_id]).encode()

    def new_key(self, tenant: str, account_id: str) -> tuple[bytes, str]:
        dek = secrets.token_bytes(32)
        return dek, self.kem.wrap(dek, self._context(tenant, account_id))

    def open_key(self, tenant: str, account_id: str, wrapped: str) -> bytes:
        return self.kem.unwrap(wrapped, self._context(tenant, account_id))

    def seal_field(self, dek: bytes, tenant: str, account_id: str, name: str, value: str | None) -> str | None:
        if value is None:
            return None
        nonce = secrets.token_bytes(12)
        aad = self._context(tenant, account_id) + name.encode()
        return _FIELD + _b64e(nonce + AESGCM(dek).encrypt(nonce, scrub_surrogates(value).encode(), aad))

    def open_field(self, dek: bytes, tenant: str, account_id: str, name: str, token: str | None) -> str | None:
        if token is None:
            return None
        if not token.startswith(_FIELD):
            raise CryptoError(f"account field {name} is not encrypted")
        blob = _b64d(token[len(_FIELD):])
        try:
            return AESGCM(dek).decrypt(blob[:12], blob[12:], self._context(tenant, account_id) + name.encode()).decode()
        except (InvalidTag, ValueError) as exc:
            raise CryptoError(f"account field {name} failed authentication (tampered or moved)") from exc

    def index(self, kind: str, tenant: str, value: str, *, exact: bool = False) -> str:
        """Keyed fingerprint for equality lookups; without the master key it says nothing about the value."""
        v = value if exact else canonical_name(value)
        msg = json.dumps([kind, "exact" if exact else "folded", tenant, scrub_surrogates(v)]).encode()
        return hmac.new(self._index_key, msg, hashlib.sha256).hexdigest()

    # --------------------------------------------- login names and records in other tables
    def seal_name(self, column: str, value: str | None) -> str | None:
        if value is None or value == "":
            return value
        return _NAME + _b64e(self._siv.encrypt(scrub_surrogates(str(value)).encode(), [column.encode()]))

    def open_name(self, column: str, value: str | None) -> str | None:
        """Rows written before encryption are plain text and stay readable until the upgrade has rewritten them."""
        if not isinstance(value, str) or not value.startswith(_NAME):
            return value
        try:
            return self._siv.decrypt(_b64d(value[len(_NAME):]), [column.encode()]).decode()
        except (InvalidTag, CryptoError, ValueError):
            log.error("a value in %s cannot be decrypted: altered, or written with another master key", column)
            return UNREADABLE

    def seal_doc(self, column: str, value: Any) -> str | None:
        if value is None:
            return None
        from ..util.jsonutil import dumps
        nonce = secrets.token_bytes(12)
        return _DOC + _b64e(nonce + self._doc.encrypt(nonce, scrub_surrogates(dumps(value)).encode(), column.encode()))

    def open_doc(self, column: str, value: Any) -> Any:
        if not isinstance(value, str) or not value.startswith(_DOC):
            return value
        try:
            blob = _b64d(value[len(_DOC):])
            return json.loads(self._doc.decrypt(blob[:12], blob[12:], column.encode()))
        except (InvalidTag, CryptoError, ValueError):
            log.error("a record in %s cannot be decrypted: altered, or written with another master key", column)
            return {"error": UNREADABLE}

    @staticmethod
    def is_sealed(value: Any) -> bool:
        return isinstance(value, str) and value.startswith((_NAME, _DOC))
