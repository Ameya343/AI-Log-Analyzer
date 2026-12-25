"""Offline licence verification: a signed licence file unlocks editions and features.

A licence is a small JSON document signed by the vendor's Ed25519 key. ALA bundles the vendor
**public** key(s) only (``data/license/vendor_pubkeys.json``); the private key stays with the vendor
and never ships, so no one who only has the software can forge a licence. Verification is fully
offline - nothing is sent anywhere, no clock server, no activation call - which fits ALA's privacy
model. A tampered, wrong-key or expired licence is refused; a missing one leaves ALA in the limited
``community`` edition.

This is licence *enforcement*, not copy-prevention magic: a determined person can still read the
code. What it does is make an unlicensed or tampered deployment fail closed and say so, and make the
licence itself impossible to edit (the signature breaks). Shipping compiled builds (see
``packaging/``) keeps the source out of the common case.
"""
from __future__ import annotations

import base64
import hashlib
import json
import platform
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..util.jsonutil import canonical_json

BUNDLED_KEYS = Path(__file__).resolve().parent.parent / "data" / "license" / "vendor_pubkeys.json"
MAX_LICENSE_BYTES = 64 * 1024               # a licence is a few hundred bytes; cap to refuse a decompression/DoS file
SCHEMA = 1

# What each edition may do when enforcement is on. A licence can grant more features and raise limits,
# but never below the floor its edition sets here. "community" is what an unlicensed install gets.
EDITIONS: dict[str, dict[str, Any]] = {
    "community":  {"features": {"core", "pcap", "compliance_report"}, "max_tenants": 1},
    "trial":      {"features": {"*"}, "max_tenants": 3},
    "enterprise": {"features": {"*"}, "max_tenants": 0},          # 0 == unlimited
    "oem":        {"features": {"*"}, "max_tenants": 0},
}
# Features a build asks about; "*" in a feature set means "all of these".
ALL_FEATURES = frozenset({"core", "multi_tenant", "scale_out", "siem", "cloud", "llm", "pcap", "compliance_report"})
FIELDS = ("schema", "license_id", "licensee", "edition", "issued", "expires", "features", "max_tenants",
          "host_ids", "notes")


class LicenseError(ValueError):
    """The licence is missing, malformed, unsigned, signed by an unknown key, tampered or expired."""


# ----------------------------------------------------------------------------- bytes that get signed
def _canonical(doc: dict[str, Any]) -> bytes:
    """The licence without its signature, as deterministic bytes. Signing and checking use this."""
    body = {k: doc[k] for k in sorted(doc) if k != "signature"}
    return canonical_json(body).encode("utf-8")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    raw = base64.b64decode(s.encode("ascii"), validate=True)
    if _b64(raw) != s:                          # base64 ignores the unused bits of the last character
        raise ValueError("not the text that was signed")
    return raw


# ----------------------------------------------------------------------------- vendor keys
def load_public_key(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise LicenseError("vendor key is not an Ed25519 public key")
    return key


def key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


@lru_cache(maxsize=4)
def _bundled_keys() -> tuple[tuple[str, Ed25519PublicKey], ...]:
    try:
        data = json.loads(BUNDLED_KEYS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    out = []
    for entry in data.get("keys", []):
        try:
            key = load_public_key(entry["pem"])
        except (LicenseError, ValueError, TypeError, KeyError):
            continue
        out.append((entry.get("kid") or key_id(key), key))
    return tuple(out)


def vendor_keys(extra_pems: Iterable[str] = ()) -> dict[str, Ed25519PublicKey]:
    """kid -> public key, from the bundled file plus any the operator added in the config."""
    keys = dict(_bundled_keys())
    for pem in extra_pems:
        try:
            key = load_public_key(pem)
        except (LicenseError, ValueError):
            continue
        keys[key_id(key)] = key
    return keys


# ----------------------------------------------------------------------------- signing (vendor side)
def new_vendor_key() -> tuple[str, str]:
    """(private PEM, public PEM). The vendor keeps the private PEM secret and ships the public one."""
    priv = Ed25519PrivateKey.generate()
    private_pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()
    public_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return private_pem, public_pem


def sign_license(doc: dict[str, Any], private_pem: str) -> dict[str, Any]:
    """Return the licence with a ``signature`` field. ``doc`` holds the fields in :data:`FIELDS`."""
    priv = serialization.load_pem_private_key(private_pem.encode("utf-8"), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise LicenseError("vendor private key is not Ed25519")
    out = {k: doc[k] for k in FIELDS if k in doc}
    out.setdefault("schema", SCHEMA)
    kid = key_id(priv.public_key())
    sig = priv.sign(_canonical(out))
    out["signature"] = f"ed25519:{kid}:{_b64(sig)}"
    return out


def issue_license(licensee: str, *, edition: str = "enterprise", days: int | None = 365,
                  features: Iterable[str] | None = None, max_tenants: int | None = None,
                  host_ids: Iterable[str] | None = None, notes: str = "",
                  now: datetime | None = None) -> dict[str, Any]:
    """Build an unsigned licence document. ``days=None`` means perpetual. Pass it to :func:`sign_license`."""
    if edition not in EDITIONS:
        raise LicenseError(f"unknown edition {edition!r}")
    now = now or datetime.now(timezone.utc)
    doc: dict[str, Any] = {
        "schema": SCHEMA, "license_id": "lic-" + secrets.token_hex(8), "licensee": licensee, "edition": edition,
        "issued": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "features": sorted(features) if features is not None else sorted(EDITIONS[edition]["features"]),
        "max_tenants": EDITIONS[edition]["max_tenants"] if max_tenants is None else int(max_tenants),
        "host_ids": sorted(host_ids) if host_ids else [], "notes": notes[:500]}
    if days is not None:
        from datetime import timedelta
        doc["expires"] = (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return doc


# ----------------------------------------------------------------------------- verifying (runtime side)
def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise LicenseError("licence time is not text")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise LicenseError(f"licence time {value!r} is not an instant") from exc


def verify_signature(doc: dict[str, Any], keys: dict[str, Ed25519PublicKey]) -> str:
    """Return the key id that signed the licence, or raise. Never trusts the document's own key id alone:
    the signature must verify against the bundled/configured public key of that id."""
    sig = doc.get("signature")
    if not isinstance(sig, str) or sig.count(":") != 2 or not sig.startswith("ed25519:"):
        raise LicenseError("licence is not signed")
    _, kid, b64 = sig.split(":", 2)
    key = keys.get(kid)
    if key is None:
        raise LicenseError("licence is signed by an unknown key (not this product's vendor)")
    try:
        key.verify(_unb64(b64), _canonical(doc))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise LicenseError("licence signature does not match (tampered or wrong key)") from exc
    return kid


@dataclass(frozen=True)
class License:
    """A verified, parsed licence. :meth:`check` turns it into a live decision for this machine and clock."""
    license_id: str
    licensee: str
    edition: str
    issued: datetime
    expires: datetime | None
    features: frozenset[str]
    max_tenants: int
    host_ids: tuple[str, ...]
    key_id: str
    notes: str = ""

    @classmethod
    def parse(cls, doc: dict[str, Any], keys: dict[str, Ed25519PublicKey]) -> "License":
        if not isinstance(doc, dict):
            raise LicenseError("licence is not an object")
        if doc.get("schema") != SCHEMA:
            raise LicenseError(f"licence schema {doc.get('schema')!r} is not supported")
        kid = verify_signature(doc, keys)       # everything below is now trusted: it is inside the signature
        edition = doc.get("edition")
        if edition not in EDITIONS:
            raise LicenseError(f"unknown edition {edition!r}")
        feats = doc.get("features")
        if not isinstance(feats, list) or not all(isinstance(f, str) for f in feats):
            raise LicenseError("licence features are malformed")
        hosts = doc.get("host_ids") or []
        if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
            raise LicenseError("licence host_ids are malformed")
        granted = ALL_FEATURES if "*" in feats else (frozenset(feats) | EDITIONS[edition]["features"])
        if "*" in EDITIONS[edition]["features"]:
            granted = ALL_FEATURES
        mt = doc.get("max_tenants", EDITIONS[edition]["max_tenants"])
        if not isinstance(mt, int) or isinstance(mt, bool) or mt < 0:
            raise LicenseError("licence max_tenants is malformed")
        return cls(license_id=str(doc.get("license_id") or "")[:100], licensee=str(doc.get("licensee") or "")[:200],
                   edition=edition, issued=_parse_time(doc.get("issued")),
                   expires=_parse_time(doc["expires"]) if doc.get("expires") else None,
                   features=granted & ALL_FEATURES, max_tenants=mt, host_ids=tuple(hosts), key_id=kid,
                   notes=str(doc.get("notes") or "")[:500])

    def expired(self, now: datetime) -> bool:
        return self.expires is not None and now > self.expires

    def bound_ok(self, fingerprint: str) -> bool:
        return not self.host_ids or fingerprint in self.host_ids


# ----------------------------------------------------------------------------- this machine
def _install_id(data_dir: Path) -> str:
    """A random id made once per install and kept in the data directory. Local only - never sent anywhere."""
    path = Path(data_dir) / "license" / "install_id"
    try:
        return path.read_text(encoding="utf-8").strip()[:64]
    except OSError:
        path.parent.mkdir(parents=True, exist_ok=True)
        value = secrets.token_hex(16)
        try:
            path.write_text(value, encoding="utf-8")
        except OSError:
            pass
        return value


def machine_fingerprint(data_dir: str | Path) -> str:
    """A stable id for this install, from the OS, the CPU kind and a per-install random id. No hardware
    serial, no MAC address and no network call - the value is derived locally and only ever compared with
    the ``host_ids`` inside a signed licence."""
    basis = "|".join((platform.system(), platform.machine(), _install_id(Path(data_dir))))
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24].upper()
    return "-".join(digest[i:i + 6] for i in range(0, 24, 6))


# ----------------------------------------------------------------------------- the runtime manager
@dataclass
class LicenseStatus:
    edition: str
    licensed: bool
    enforced: bool
    features: frozenset[str]
    max_tenants: int
    licensee: str = ""
    license_id: str = ""
    expires: str | None = None
    reason: str = ""                       # why a licence was refused, when one was present but invalid
    fingerprint: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"edition": self.edition, "licensed": self.licensed, "enforced": self.enforced,
                "features": sorted(self.features), "max_tenants": self.max_tenants, "licensee": self.licensee,
                "license_id": self.license_id, "expires": self.expires, "reason": self.reason,
                "fingerprint": self.fingerprint}


def read_license_file(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    raw = p.read_bytes()
    if len(raw) > MAX_LICENSE_BYTES:
        raise LicenseError("licence file is too large to be a licence")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:   # RecursionError: deeply nested JSON (DoS)
        raise LicenseError("licence file is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise LicenseError("licence file is not a licence object")
    return doc


class LicenseManager:
    """Loads and checks the licence once at start-up, then answers feature and limit questions.

    ``enforced`` is False unless the build turns it on (``security.license_enforcement``) or asks that a
    licence be required. While it is off, every feature is allowed and limits do not bite, so source and
    development runs are never blocked - only built, shipped products enable it.
    """

    def __init__(self, *, data_dir: str | Path, enforced: bool = False, require: bool = False,
                 license_path: str | Path | None = None, extra_keys: Iterable[str] = (),
                 development: bool = False, now: datetime | None = None) -> None:
        self.data_dir = Path(data_dir)
        self.development = development
        self.require = require and not development
        self.enforced = (enforced or require) and not development
        self.fingerprint = machine_fingerprint(self.data_dir)
        self._keys = vendor_keys(extra_keys)
        self.license: License | None = None
        self.reason = ""
        now = now or datetime.now(timezone.utc)
        path = Path(license_path) if license_path else self.data_dir / "license" / "license.lic"
        if path.exists():
            try:
                lic = License.parse(read_license_file(path), self._keys)
                if lic.expired(now):
                    raise LicenseError("licence expired on " + lic.expires.strftime("%Y-%m-%d"))  # type: ignore[union-attr]
                if not lic.bound_ok(self.fingerprint):
                    raise LicenseError("licence is for another machine")
                self.license = lic
            except LicenseError as exc:
                self.reason = str(exc)
        elif self.require:
            self.reason = "no licence file found"

    # -- what the build gets --------------------------------------------------------
    @property
    def edition(self) -> str:
        if self.development or not self.enforced:
            return self.license.edition if self.license else ("development" if self.development else "unlicensed")
        return self.license.edition if self.license else "community"

    @property
    def features(self) -> frozenset[str]:
        if self.development or not self.enforced:
            return ALL_FEATURES
        if self.license:
            return self.license.features
        return frozenset(EDITIONS["community"]["features"])

    @property
    def max_tenants(self) -> int:
        if self.development or not self.enforced:
            return 0
        if self.license:
            return self.license.max_tenants
        return EDITIONS["community"]["max_tenants"]

    @property
    def licensed(self) -> bool:
        return self.license is not None

    def has_feature(self, name: str) -> bool:
        return not self.enforced or self.development or name in self.features or "core" == name

    def require_feature(self, name: str, what: str = "") -> None:
        """Raise :class:`LicenseError` when a build with enforcement on lacks ``name``."""
        if self.has_feature(name):
            return
        thing = what or name
        raise LicenseError(f"{thing} needs a licence with the '{name}' feature; this is the {self.edition} edition"
                           + (f" ({self.reason})" if self.reason else ""))

    def tenants_ok(self, count: int) -> bool:
        return not self.enforced or self.development or self.max_tenants == 0 or count <= self.max_tenants

    def require_tenants(self, count: int) -> None:
        if not self.tenants_ok(count):
            raise LicenseError(f"this licence ({self.edition}) allows {self.max_tenants} organisation(s); "
                               f"{count} are configured")

    def startup_error(self) -> str | None:
        """A build that requires a licence but has none (or an invalid one) must not start. Returns the message."""
        if self.require and self.license is None:
            return "ALA is set to require a licence, but none is valid: " + (self.reason or "no licence installed")
        return None

    def status(self) -> LicenseStatus:
        lic = self.license
        return LicenseStatus(
            edition=self.edition, licensed=self.licensed, enforced=self.enforced, features=self.features,
            max_tenants=self.max_tenants, licensee=lic.licensee if lic else "", license_id=lic.license_id if lic else "",
            expires=lic.expires.strftime("%Y-%m-%dT%H:%M:%SZ") if lic and lic.expires else None, reason=self.reason,
            fingerprint=self.fingerprint)
