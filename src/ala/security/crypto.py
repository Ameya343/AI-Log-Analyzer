"""Key management, field encryption, pseudonymisation and signatures.

One master key (from env, file or Vault) derives independent per-tenant keys with HKDF:

* ``enc``    AES-256-GCM for sensitive fields at rest (NFR-8)
* ``pseudo`` HMAC-SHA256 for consistent pseudonyms of users and IPs (NFR-9)
* ``sign``   Ed25519 for tamper-evident alerts, explanations and reports (NFR-10)
* ``model``  HMAC for model-artifact signatures checked before loading (NFR-11)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..util.jsonutil import canonical_json
from ..util.text import scrub_surrogates
from .secrets import resolve_secret


class CryptoError(RuntimeError):
    pass


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64d_exact(s: str) -> bytes:
    """Reads back what ``_b64e`` wrote and nothing else. Plain base64 skips characters it does not know and ignores
    the unused bits of the last one, so some changes to a token or a signature would go unnoticed."""
    raw = _b64d(s)
    if _b64e(raw) != s:
        raise ValueError("not the text that was written")
    return raw


class KeyManager:
    def __init__(self, master_key: bytes) -> None:
        if len(master_key) < 32:
            raise CryptoError("master key must be at least 32 bytes")
        self._master = master_key
        self._derive = lru_cache(maxsize=4096)(self._derive_uncached)

    @classmethod
    def from_reference(cls, ref: str, *, data_dir: str | Path | None = None,
                       allow_generated: bool = False) -> "KeyManager":
        value = resolve_secret(ref) if ref else None
        if value:
            try:
                raw = _b64d(value.strip())
            except ValueError as exc:
                raise CryptoError("master key must be url-safe base64") from exc
            return cls(raw)
        if not allow_generated or data_dir is None:
            raise CryptoError("no master key: set ALA_MASTER_KEY (32+ random bytes, base64) or use a vault reference")
        path = Path(data_dir) / "master.key"
        if path.exists():
            return cls(_b64d(path.read_text(encoding="utf-8").strip()))
        path.parent.mkdir(parents=True, exist_ok=True)
        key = secrets.token_bytes(32)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_b64e(key))
        return cls(key)

    @staticmethod
    def generate_master_key() -> str:
        return _b64e(secrets.token_bytes(32))

    def _derive_uncached(self, tenant: str, purpose: str, length: int = 32) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=length, salt=b"ala-key-derivation-v1",
                    info=f"{purpose}|{tenant}".encode()).derive(self._master)

    def derive(self, tenant: str, purpose: str, length: int = 32) -> bytes:
        return self._derive(tenant, purpose, length)

    # -- encryption -------------------------------------------------------------
    def encrypt(self, tenant: str, plaintext: bytes | str, aad: bytes = b"") -> str:
        if isinstance(plaintext, str):
            plaintext = scrub_surrogates(plaintext).encode("utf-8")
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self.derive(tenant, "enc")).encrypt(nonce, plaintext, aad + tenant.encode())
        return "v1." + _b64e(nonce + ct)

    def decrypt(self, tenant: str, token: str, aad: bytes = b"") -> bytes:
        """Fails closed: anything other than an authentic token for this tenant and AAD raises CryptoError."""
        if not isinstance(token, str) or not token.startswith("v1."):
            raise CryptoError("unknown ciphertext version")
        try:
            blob = b64d_exact(token[3:])
        except (ValueError, TypeError) as exc:      # non-base64 or non-ASCII text
            raise CryptoError("malformed ciphertext") from exc
        if len(blob) < 12 + 16:                     # nonce + GCM tag
            raise CryptoError("ciphertext too short")
        try:
            return AESGCM(self.derive(tenant, "enc")).decrypt(blob[:12], blob[12:], aad + tenant.encode())
        except InvalidTag as exc:
            raise CryptoError("ciphertext failed authentication (tampered or wrong tenant)") from exc

    # -- pseudonymisation -----------------------------------------------------------
    def pseudonymize(self, tenant: str, kind: str, value: Any) -> str:
        # casefold, not lower: "Straße"/"STRASSE" and final/medial sigma are the same identity
        text = scrub_surrogates(f"{kind}:{str(value).casefold()}")
        digest = hmac.new(self.derive(tenant, "pseudo"), text.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{kind[:4]}_{digest[:16]}"

    # -- MACs ------------------------------------------------------------------------
    def mac(self, purpose: str, data: bytes, tenant: str = "_platform") -> str:
        return hmac.new(self.derive(tenant, purpose), data, hashlib.sha256).hexdigest()

    def verify_mac(self, purpose: str, data: bytes, tag: str, tenant: str = "_platform") -> bool:
        return hmac.compare_digest(self.mac(purpose, data, tenant), tag or "")

    # -- signatures ---------------------------------------------------------------------
    def _signing_key(self, tenant: str) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(self.derive(tenant, "sign"))

    def public_key(self, tenant: str) -> Ed25519PublicKey:
        return self._signing_key(tenant).public_key()

    def key_id(self, tenant: str) -> str:
        raw = self.public_key(tenant).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return hashlib.sha256(raw).hexdigest()[:16]

    def public_key_pem(self, tenant: str) -> str:
        return self.public_key(tenant).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

    @staticmethod
    def _signable(doc: dict[str, Any]) -> bytes:
        body = {k: v for k, v in doc.items() if k != "signature"}
        return scrub_surrogates(canonical_json(body)).encode("utf-8")

    def sign(self, tenant: str, doc: dict[str, Any]) -> str:
        sig = self._signing_key(tenant).sign(self._signable(doc))
        return f"ed25519:{self.key_id(tenant)}:{_b64e(sig)}"

    def sign_bytes(self, tenant: str, data: bytes) -> str:
        return f"ed25519:{self.key_id(tenant)}:{_b64e(self._signing_key(tenant).sign(data))}"

    def verify(self, tenant: str, doc: dict[str, Any], signature: str | None) -> bool:
        return self.verify_bytes(tenant, self._signable(doc), signature)

    def verify_bytes(self, tenant: str, data: bytes, signature: str | None) -> bool:
        if not isinstance(signature, str) or not signature.startswith("ed25519:"):
            return False
        try:
            _, kid, sig = signature.split(":", 2)
            if kid != self.key_id(tenant):
                return False
            self.public_key(tenant).verify(b64d_exact(sig), data)
            return True
        except (InvalidSignature, ValueError):
            return False
