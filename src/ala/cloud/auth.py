"""Request signing and token exchange for the cloud vendors.

Written on top of ``cryptography`` and the standard library, so ALA needs no vendor SDK. Every function here is pure
(no network) except the token classes, which call one fixed address of their vendor through the guarded client.
Tests check them against the vendors' published examples.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Any, Callable
from urllib.parse import parse_qsl, quote, urlsplit

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


class CloudAuthError(ValueError):
    """The credentials cannot be used. The message never contains any part of them."""


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def _rfc3986(value: str) -> str:
    return quote(value, safe="-_.~")


def _query(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


# ----------------------------------------------------------------------------------- AWS
@dataclass
class AwsKeys:
    access_key: str
    secret_key: str = field(repr=False)
    session_token: str | None = field(default=None, repr=False)
    expires: float | None = None


def sign_aws(method: str, url: str, headers: dict[str, str], body: bytes, keys: AwsKeys, *, region: str, service: str,
             now: datetime | None = None) -> dict[str, str]:
    """AWS Signature Version 4. Returns the headers to send."""
    now = now or datetime.now(timezone.utc)
    stamp, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    parts = urlsplit(url)
    payload = hashlib.sha256(body).hexdigest()
    out = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    out.update({"host": parts.netloc, "x-amz-date": stamp})
    if service == "s3":
        out["x-amz-content-sha256"] = payload
    if keys.session_token:
        out["x-amz-security-token"] = keys.session_token
    signed = ";".join(sorted(out))
    # S3 signs the path as it is sent; every other service signs it encoded once more
    path = (parts.path or "/") if service == "s3" else quote(parts.path or "/", safe="/-_.~")
    query = "&".join(f"{_rfc3986(k)}={_rfc3986(v)}" for k, v in sorted(_query(url)))
    canonical = "\n".join([method.upper(), path, query, "".join(f"{k}:{out[k]}\n" for k in sorted(out)), signed, payload])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(b"AWS4" + keys.secret_key.encode(), day), region), service), "aws4_request")
    sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out["authorization"] = (f"AWS4-HMAC-SHA256 Credential={keys.access_key}/{scope}, SignedHeaders={signed}, "
                            f"Signature={sig}")
    return out


# ------------------------------------------------------------------------------- Alibaba
def sign_alibaba(method: str, url: str, headers: dict[str, str], body: bytes, access_key: str, secret_key: str, *,
                 action: str, version: str, nonce: str, now: datetime | None = None,
                 security_token: str | None = None) -> dict[str, str]:
    """Alibaba Cloud signature V3 (ACS3-HMAC-SHA256)."""
    now = now or datetime.now(timezone.utc)
    parts = urlsplit(url)
    payload = hashlib.sha256(body).hexdigest()
    out = {k.lower(): str(v).strip() for k, v in headers.items()}
    out.update({"host": parts.netloc, "x-acs-action": action, "x-acs-version": version, "x-acs-signature-nonce": nonce,
                "x-acs-date": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "x-acs-content-sha256": payload})
    if security_token:
        out["x-acs-security-token"] = security_token
    signed = sorted(k for k in out if k.startswith("x-acs-") or k in ("host", "content-type"))
    query = "&".join(f"{_rfc3986(k)}={_rfc3986(v)}" for k, v in sorted(_query(url)))
    canonical = "\n".join([method.upper(), quote(parts.path or "/", safe="/-_.~"), query,
                           "".join(f"{k}:{out[k]}\n" for k in signed), ";".join(signed), payload])
    to_sign = "ACS3-HMAC-SHA256\n" + hashlib.sha256(canonical.encode()).hexdigest()
    sig = hmac.new(secret_key.encode(), to_sign.encode(), hashlib.sha256).hexdigest()
    out["authorization"] = f"ACS3-HMAC-SHA256 Credential={access_key},SignedHeaders={';'.join(signed)},Signature={sig}"
    return out


# ------------------------------------------------------------------------------------ RSA
def load_rsa_key(pem: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    text = (pem or "").strip().replace("\\n", "\n")
    if "BEGIN" in text and "\n" not in text:              # a form field that removed the line breaks
        head, _, rest = text.partition("KEY-----")
        inner, _, tail = rest.partition("-----END")
        text = f"{head}KEY-----\n" + "\n".join(inner.split()) + f"\n-----END{tail}"
    try:
        key = load_pem_private_key(text.encode(), password=None)
    except Exception as exc:  # noqa: BLE001 - several exception types; none may quote the key
        raise CloudAuthError("the private key is not a readable PEM key without a password") from exc
    if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
        raise CloudAuthError("the private key must be an RSA key of at least 2048 bits")
    return key


def _rs256(key: Any, message: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.hashes import SHA256
    return key.sign(message, padding.PKCS1v15(), SHA256())


def sign_oci(method: str, url: str, headers: dict[str, str], body: bytes, *, key: Any, key_id: str,
             now: datetime | None = None) -> dict[str, str]:
    """Oracle Cloud request signature (draft-cavage HTTP signatures, rsa-sha256, version 1)."""
    now = now or datetime.now(timezone.utc)
    parts = urlsplit(url)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    out = {k.lower(): str(v) for k, v in headers.items()}
    out.update({"date": format_datetime(now.astimezone(timezone.utc), usegmt=True), "host": parts.netloc})
    names = ["date", "(request-target)", "host"]
    if method.upper() in ("POST", "PUT", "PATCH"):
        out.setdefault("content-type", "application/json")
        out.update({"content-length": str(len(body)),
                    "x-content-sha256": base64.b64encode(hashlib.sha256(body).digest()).decode()})
        names += ["content-length", "content-type", "x-content-sha256"]
    text = "\n".join(f"{n}: {method.lower()} {target}" if n == "(request-target)" else f"{n}: {out[n]}" for n in names)
    sig = base64.b64encode(_rs256(key, text.encode())).decode()
    out["authorization"] = (f'Signature version="1",headers="{" ".join(names)}",keyId="{key_id}",'
                            f'algorithm="rsa-sha256",signature="{sig}"')
    return out


# --------------------------------------------------------------------------------- tokens
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@dataclass
class GoogleKey:
    email: str
    key: Any = field(repr=False)
    key_id: str | None = None

    @classmethod
    def parse(cls, text: str) -> GoogleKey:
        try:
            doc = json.loads(text)
        except (ValueError, binascii.Error) as exc:
            raise CloudAuthError("paste the whole JSON key file of the service account") from exc
        if not isinstance(doc, dict) or doc.get("type") != "service_account" or not doc.get("private_key") or \
                not str(doc.get("client_email") or "").endswith(".gserviceaccount.com"):
            raise CloudAuthError("the JSON is not the key file of a Google service account")
        return cls(str(doc["client_email"]), load_rsa_key(str(doc["private_key"])), doc.get("private_key_id"))

    def assertion(self, scope: str, *, subject: str | None = None, now: float | None = None) -> str:
        """A signed JWT. The audience is fixed: a ``token_uri`` in the key file is not trusted."""
        t = int(now or time.time())
        head = {"alg": "RS256", "typ": "JWT", **({"kid": self.key_id} if self.key_id else {})}
        claims = {"iss": self.email, "scope": scope, "aud": "https://oauth2.googleapis.com/token", "iat": t, "exp": t + 3600}
        if subject:
            claims["sub"] = subject
        msg = f"{_b64url(json.dumps(head).encode())}.{_b64url(json.dumps(claims).encode())}"
        return f"{msg}.{_b64url(_rs256(self.key, msg.encode()))}"


class TokenCache:
    """Short-lived access tokens in memory only, renewed shortly before they expire."""

    def __init__(self, fetch: Callable[[str], tuple[str, float]], clock: Callable[[], float] = time.time) -> None:
        self._fetch, self._clock = fetch, clock
        self._lock = threading.Lock()
        self._tokens: dict[str, tuple[str, float]] = {}

    def get(self, scope: str) -> str:
        with self._lock:
            token, until = self._tokens.get(scope, ("", 0.0))
            if not token or self._clock() >= until:
                token, lifetime = self._fetch(scope)
                if not token:
                    raise CloudAuthError("the vendor's sign-in service gave no access token")
                self._tokens[scope] = (token, self._clock() + max(30.0, lifetime - 120.0))
            return token

    def forget(self) -> None:
        with self._lock:
            self._tokens.clear()
