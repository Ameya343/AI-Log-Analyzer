"""Tests for offline licence verification (ala.security.license) and its enforcement wiring.

The licence is a signed, offline document: these tests prove a valid licence is accepted, every kind of
tampered / expired / wrong-key / wrong-machine licence is refused, the machine fingerprint is stable and
makes no network call, and that a build with enforcement on gates enterprise features and the tenant limit
while a source/dev build is never blocked. A fresh vendor keypair is generated per test and trusted via
``extra_keys`` so nothing depends on the bundled key's (undistributed) private half.
"""
from __future__ import annotations

import json
import socket
from datetime import datetime, timedelta, timezone

import pytest

from ala.security import license as L

UTC = timezone.utc
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


# --------------------------------------------------------------------------- helpers / fixtures
@pytest.fixture
def vendor():
    """A throwaway vendor keypair plus the trust set that accepts it."""
    priv, pub = L.new_vendor_key()
    return {"priv": priv, "pub": pub, "keys": L.vendor_keys([pub])}


def make(vendor, **kw):
    """Issue + sign a licence with the test vendor key. kw overrides issue_license defaults."""
    kw.setdefault("now", NOW)
    doc = L.issue_license(kw.pop("licensee", "Test Org"), **kw)
    return L.sign_license(doc, vendor["priv"])


def parse(vendor, signed, now=NOW):
    lic = L.License.parse(signed, vendor["keys"])
    assert not lic.expired(now)
    return lic


# --------------------------------------------------------------------------- bundled key / vendor keys
def test_bundled_pubkey_file_present_and_valid():
    keys = L.vendor_keys()
    assert keys, "a vendor public key must ship with the product"
    for kid, key in keys.items():
        assert len(kid) == 16 and L.key_id(key) == kid


def test_bundled_private_key_is_not_in_the_package():
    import ala
    pkg = __import__("pathlib").Path(ala.__file__).resolve().parent
    hits = [p for p in pkg.rglob("*") if p.is_file() and (
        "private" in p.name.lower() or p.suffix in {".key", ".pem"} and "priv" in p.read_text(errors="ignore").lower()[:80])]
    assert not hits, f"a private key must never ship inside the package: {hits}"


def test_vendor_keys_adds_extra(vendor):
    assert L.key_id(L.load_public_key(vendor["pub"])) in vendor["keys"]


def test_vendor_keys_ignores_bad_extra_pem():
    keys = L.vendor_keys(["not a pem", "-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----"])
    assert keys == dict(L._bundled_keys())            # the junk was dropped, bundled kept


def test_load_public_key_rejects_rsa():
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with pytest.raises(L.LicenseError):
        L.load_public_key(pem)


def test_key_id_is_deterministic(vendor):
    assert L.key_id(L.load_public_key(vendor["pub"])) == L.key_id(L.load_public_key(vendor["pub"]))


def test_two_keys_have_different_ids():
    _, a = L.new_vendor_key()
    _, b = L.new_vendor_key()
    assert L.key_id(L.load_public_key(a)) != L.key_id(L.load_public_key(b))


# --------------------------------------------------------------------------- sign / verify round-trip
@pytest.mark.parametrize("edition", sorted(L.EDITIONS))
def test_roundtrip_every_edition(vendor, edition):
    lic = parse(vendor, make(vendor, edition=edition))
    assert lic.edition == edition


@pytest.mark.parametrize("days", [1, 7, 30, 365, 3650])
def test_roundtrip_expiry_days(vendor, days):
    lic = parse(vendor, make(vendor, days=days))
    assert lic.expires == NOW + timedelta(days=days)


def test_roundtrip_perpetual(vendor):
    lic = parse(vendor, make(vendor, days=None))
    assert lic.expires is None and not lic.expired(NOW + timedelta(days=100000))


def test_signature_shape(vendor):
    sig = make(vendor)["signature"]
    scheme, kid, b64 = sig.split(":")
    assert scheme == "ed25519" and kid in vendor["keys"] and b64


def test_verify_returns_signing_kid(vendor):
    signed = make(vendor)
    assert L.verify_signature(signed, vendor["keys"]) == L.key_id(L.load_public_key(vendor["pub"]))


def test_licensee_and_notes_roundtrip(vendor):
    lic = parse(vendor, make(vendor, licensee="Örg \u00e9 Ltd", notes="site licence"))
    assert lic.licensee == "Örg \u00e9 Ltd" and lic.notes == "site licence"


# --------------------------------------------------------------------------- tamper rejection
@pytest.mark.parametrize("field,value", [
    ("edition", "oem"), ("licensee", "Someone Else"), ("max_tenants", 9999),
    ("expires", "2099-01-01T00:00:00Z"), ("issued", "2000-01-01T00:00:00Z"),
    ("license_id", "lic-forged"), ("features", ["core", "siem", "cloud", "scale_out"]),
    ("host_ids", ["AAAAAA-BBBBBB-CCCCCC-DDDDDD"]), ("notes", "upgraded"), ("schema", 1),
])
def test_tamper_any_field_is_rejected(vendor, field, value):
    signed = make(vendor, edition="community", days=30)
    signed[field] = value                              # change a field but keep the old signature
    if field == "schema" and signed.get("schema") == value:
        pytest.skip("value unchanged")
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_added_field_is_rejected(vendor):
    signed = make(vendor)
    signed["extra"] = "sneaky"
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_removed_field_is_rejected(vendor):
    signed = make(vendor)
    del signed["max_tenants"]
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_no_change_of_the_last_character_goes_unnoticed(vendor):
    signed = make(vendor)
    sig = signed["signature"]                              # 64 bytes: two padding signs, four unused bits before them
    for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/":
        if c != sig[-3]:
            with pytest.raises(L.LicenseError):
                L.verify_signature({**signed, "signature": sig[:-3] + c + "=="}, vendor["keys"])
    assert L.verify_signature(signed, vendor["keys"])


def test_signature_bitflip_rejected(vendor):
    signed = make(vendor)
    scheme, kid, b64 = signed["signature"].split(":")
    raw = bytearray(L._unb64(b64))
    raw[0] ^= 0x01
    signed["signature"] = f"{scheme}:{kid}:{L._b64(bytes(raw))}"
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


@pytest.mark.parametrize("sig", [
    "", "plain", "ed25519:only-two", "rsa:kid:sig", "ed25519::", "ed25519:kid:@@@notbase64@@@",
    "ed25519:kid:" + "QQ", ":::", "ed25519:kid:sig:extra",
])
def test_malformed_signature_strings(vendor, sig):
    signed = make(vendor)
    signed["signature"] = sig
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_missing_signature(vendor):
    signed = make(vendor)
    del signed["signature"]
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_unknown_signing_key(vendor):
    """A licence signed by a key the product does not bundle/trust is refused (this is the forgery guard)."""
    attacker_priv, _ = L.new_vendor_key()
    signed = L.sign_license(L.issue_license("Pirate", now=NOW), attacker_priv)
    with pytest.raises(L.LicenseError, match="unknown key"):
        L.License.parse(signed, vendor["keys"])


def test_kid_spoof_does_not_help(vendor):
    """Relabelling an attacker signature with a trusted kid still fails: the bytes don't verify."""
    attacker_priv, _ = L.new_vendor_key()
    signed = L.sign_license(L.issue_license("Pirate", now=NOW), attacker_priv)
    good_kid = next(iter(vendor["keys"]))
    _, _, b64 = signed["signature"].split(":")
    signed["signature"] = f"ed25519:{good_kid}:{b64}"
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


# --------------------------------------------------------------------------- canonical signing bytes
def test_field_order_does_not_change_signature(vendor):
    signed = make(vendor)
    shuffled = {k: signed[k] for k in reversed(list(signed))}
    assert L.License.parse(shuffled, vendor["keys"]).license_id == signed["license_id"]


def test_canonical_excludes_signature_field(vendor):
    signed = make(vendor)
    a = L._canonical(signed)
    signed2 = dict(signed, signature="ed25519:x:y")
    assert L._canonical(signed2) == a                  # signature value is not part of the signed bytes


# --------------------------------------------------------------------------- field validation
@pytest.mark.parametrize("bad", [
    {"features": "siem"}, {"features": [1, 2]}, {"features": None},
    {"host_ids": "AAA"}, {"host_ids": [1]},
    {"max_tenants": -1}, {"max_tenants": True}, {"max_tenants": "lots"}, {"max_tenants": 1.5},
    {"edition": "galaxy"}, {"edition": None},
    {"issued": "not-a-time"}, {"issued": 1234}, {"expires": "yesterday"},
    {"schema": 2}, {"schema": "1"}, {"schema": None},
])
def test_malformed_but_signed_fields_rejected(vendor, bad):
    """Even correctly signed, a document with an out-of-contract field is refused."""
    doc = L.issue_license("Org", now=NOW)
    doc.update(bad)
    signed = L.sign_license(doc, vendor["priv"])
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_parse_non_dict_rejected(vendor):
    for junk in ([], "x", 7, None):
        with pytest.raises(L.LicenseError):
            L.License.parse(junk, vendor["keys"])


# --------------------------------------------------------------------------- expiry / clock
def test_expiry_boundaries(vendor):
    signed = make(vendor, days=10)
    lic = L.License.parse(signed, vendor["keys"])
    assert not lic.expired(lic.expires - timedelta(seconds=1))
    assert not lic.expired(lic.expires)                # the expiry instant itself is still valid
    assert lic.expired(lic.expires + timedelta(seconds=1))


def test_manager_refuses_expired(tmp_path, vendor):
    _install(tmp_path, make(vendor, days=1))
    mgr = _mgr(tmp_path, vendor, enforced=True, now=NOW + timedelta(days=2))
    assert mgr.license is None and "expired" in mgr.reason
    assert mgr.edition == "community"


def test_manager_accepts_future_dated_within_window(tmp_path, vendor):
    _install(tmp_path, make(vendor, days=30))
    assert _mgr(tmp_path, vendor, enforced=True, now=NOW + timedelta(days=15)).edition == "enterprise"


# --------------------------------------------------------------------------- host binding
def test_unbound_licence_runs_anywhere(vendor):
    assert parse(vendor, make(vendor)).bound_ok("ANY-FINGERPRINT-HERE-0000")


def test_bound_licence_matches_listed_host(vendor):
    lic = parse(vendor, make(vendor, host_ids=["AAAAAA-111111-222222-333333", "BBBBBB-111111-222222-333333"]))
    assert lic.bound_ok("BBBBBB-111111-222222-333333")
    assert not lic.bound_ok("CCCCCC-111111-222222-333333")


def test_manager_refuses_wrong_machine(tmp_path, vendor):
    _install(tmp_path, make(vendor, host_ids=["NOT-THIS-MACHINE-000000"]))
    mgr = _mgr(tmp_path, vendor, enforced=True)
    assert mgr.license is None and "another machine" in mgr.reason


def test_manager_accepts_bound_to_this_machine(tmp_path, vendor):
    fp = L.machine_fingerprint(tmp_path)
    _install(tmp_path, make(vendor, host_ids=[fp]))
    assert _mgr(tmp_path, vendor, enforced=True).edition == "enterprise"


# --------------------------------------------------------------------------- read_license_file
def test_read_rejects_oversized(tmp_path):
    p = tmp_path / "big.lic"
    p.write_bytes(b"{" + b" " * (L.MAX_LICENSE_BYTES + 10) + b"}")
    with pytest.raises(L.LicenseError, match="too large"):
        L.read_license_file(p)


def test_read_rejects_non_json(tmp_path):
    p = tmp_path / "x.lic"
    p.write_text("this is not json", encoding="utf-8")
    with pytest.raises(L.LicenseError):
        L.read_license_file(p)


def test_read_rejects_non_utf8(tmp_path):
    p = tmp_path / "x.lic"
    p.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(L.LicenseError):
        L.read_license_file(p)


def test_read_rejects_json_array(tmp_path):
    p = tmp_path / "x.lic"
    p.write_text("[1,2,3]", encoding="utf-8")
    with pytest.raises(L.LicenseError):
        L.read_license_file(p)


def test_read_missing_file(tmp_path):
    with pytest.raises(OSError):
        L.read_license_file(tmp_path / "nope.lic")


# --------------------------------------------------------------------------- machine fingerprint (privacy)
def test_fingerprint_stable(tmp_path):
    assert L.machine_fingerprint(tmp_path) == L.machine_fingerprint(tmp_path)


def test_fingerprint_persists_install_id(tmp_path):
    fp = L.machine_fingerprint(tmp_path)
    assert (tmp_path / "license" / "install_id").exists()
    # even if platform identifiers were the same, a different install dir differs
    other = tmp_path / "other"
    assert L.machine_fingerprint(other) != fp


def test_fingerprint_format(tmp_path):
    fp = L.machine_fingerprint(tmp_path)
    parts = fp.split("-")
    assert len(parts) == 4 and all(len(p) == 6 for p in parts)
    assert fp == fp.upper()


def test_fingerprint_makes_no_network_call(tmp_path, monkeypatch):
    """Privacy guarantee: the fingerprint is derived locally and must never open a socket."""
    def boom(*a, **k):
        raise AssertionError("fingerprint attempted a network connection")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "gethostbyname", boom)
    L.machine_fingerprint(tmp_path / "fresh")          # fresh install id + recompute, both offline


def test_fingerprint_survives_unwritable_dir(tmp_path, monkeypatch):
    # if the install-id cannot be written, the fingerprint is still produced (best-effort persistence)
    import pathlib
    real = pathlib.Path.write_text
    def no_write(self, *a, **k):
        if self.name == "install_id":
            raise OSError("read-only")
        return real(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "write_text", no_write)
    assert L.machine_fingerprint(tmp_path).count("-") == 3


# --------------------------------------------------------------------------- issue_license
def test_issue_defaults(vendor):
    doc = L.issue_license("Org", now=NOW)
    assert doc["edition"] == "enterprise" and doc["license_id"].startswith("lic-")
    assert doc["schema"] == L.SCHEMA and doc["expires"]


def test_issue_unknown_edition():
    with pytest.raises(L.LicenseError):
        L.issue_license("Org", edition="galaxy")


def test_issue_perpetual_has_no_expiry():
    assert "expires" not in L.issue_license("Org", days=None)


def test_issue_max_tenants_override():
    assert L.issue_license("Org", max_tenants=5)["max_tenants"] == 5


def test_issue_notes_truncated():
    assert len(L.issue_license("Org", notes="x" * 9000)["notes"]) == 500


def test_issue_explicit_features():
    doc = L.issue_license("Org", edition="community", features=["core", "pcap"])
    assert doc["features"] == ["core", "pcap"]


def test_sign_rejects_public_key_as_private(vendor):
    with pytest.raises((L.LicenseError, ValueError)):
        L.sign_license(L.issue_license("Org"), vendor["pub"])


# --------------------------------------------------------------------------- edition feature floors
def test_enterprise_grants_all_features(vendor):
    assert parse(vendor, make(vendor, edition="enterprise")).features == L.ALL_FEATURES


def test_community_floor_even_with_empty_features(vendor):
    doc = L.issue_license("Org", edition="community", features=[])
    lic = L.License.parse(L.sign_license(doc, vendor["priv"]), vendor["keys"])
    assert L.EDITIONS["community"]["features"] <= lic.features     # edition floor is always included


def test_community_cannot_exceed_known_features(vendor):
    doc = L.issue_license("Org", edition="community", features=["core", "siem", "make_coffee"])
    lic = L.License.parse(L.sign_license(doc, vendor["priv"]), vendor["keys"])
    assert "make_coffee" not in lic.features and lic.features <= L.ALL_FEATURES
    assert "siem" in lic.features                       # a signed grant is honoured; unknown names are dropped


def test_signed_feature_set_is_honoured_exactly(vendor):
    """A community licence that was granted only 'core' must NOT come back with enterprise features."""
    doc = L.issue_license("Org", edition="community", features=["core"])
    lic = L.License.parse(L.sign_license(doc, vendor["priv"]), vendor["keys"])
    assert "siem" not in lic.features and "cloud" not in lic.features and "scale_out" not in lic.features


# --------------------------------------------------------------------------- LicenseManager
def _install(data_dir, signed):
    d = data_dir / "license"
    d.mkdir(parents=True, exist_ok=True)
    (d / "license.lic").write_text(json.dumps(signed), encoding="utf-8")


def _mgr(data_dir, vendor, **kw):
    kw.setdefault("extra_keys", [vendor["pub"]])
    return L.LicenseManager(data_dir=data_dir, **kw)


def test_manager_enforcement_off_grants_everything(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, enforced=False)
    assert mgr.features == L.ALL_FEATURES and mgr.max_tenants == 0
    assert mgr.has_feature("siem") and mgr.tenants_ok(10_000)


def test_manager_development_grants_everything(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, enforced=True, development=True)
    assert mgr.edition == "development" and mgr.has_feature("cloud") and not mgr.enforced


def test_manager_enforced_no_licence_is_community(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, enforced=True)
    assert mgr.edition == "community" and not mgr.has_feature("siem")
    assert mgr.has_feature("core") and mgr.max_tenants == 1


def test_manager_enforced_valid_licence(tmp_path, vendor):
    _install(tmp_path, make(vendor, edition="enterprise"))
    mgr = _mgr(tmp_path, vendor, enforced=True)
    assert mgr.licensed and mgr.edition == "enterprise" and mgr.has_feature("siem")


def test_require_feature_raises_when_missing(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, enforced=True)
    with pytest.raises(L.LicenseError, match="siem"):
        mgr.require_feature("siem", "SIEM deploy")


def test_require_feature_noop_when_off(tmp_path, vendor):
    _mgr(tmp_path, vendor, enforced=False).require_feature("siem")     # must not raise


def test_require_tenants(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, enforced=True)        # community: 1
    mgr.require_tenants(1)
    with pytest.raises(L.LicenseError, match="organisation"):
        mgr.require_tenants(2)


def test_unlimited_tenants_when_zero(tmp_path, vendor):
    _install(tmp_path, make(vendor, edition="enterprise", max_tenants=0))
    _mgr(tmp_path, vendor, enforced=True).require_tenants(1_000_000)   # 0 == unlimited


def test_trial_tenant_limit(tmp_path, vendor):
    _install(tmp_path, make(vendor, edition="trial"))
    mgr = _mgr(tmp_path, vendor, enforced=True)
    assert mgr.tenants_ok(3) and not mgr.tenants_ok(4)


def test_require_license_startup_error(tmp_path, vendor):
    mgr = _mgr(tmp_path, vendor, require=True)
    assert mgr.enforced and mgr.startup_error() and "require" in mgr.startup_error()


def test_require_license_satisfied(tmp_path, vendor):
    _install(tmp_path, make(vendor))
    assert _mgr(tmp_path, vendor, require=True).startup_error() is None


def test_require_license_ignored_in_dev(tmp_path, vendor):
    assert _mgr(tmp_path, vendor, require=True, development=True).startup_error() is None


def test_status_dict(tmp_path, vendor):
    _install(tmp_path, make(vendor, edition="enterprise", licensee="Acme"))
    st = _mgr(tmp_path, vendor, enforced=True).status().as_dict()
    assert st["edition"] == "enterprise" and st["licensed"] and st["enforced"]
    assert st["licensee"] == "Acme" and st["fingerprint"] and "siem" in st["features"]


def test_manager_corrupt_licence_sets_reason_not_crash(tmp_path, vendor):
    (tmp_path / "license").mkdir(parents=True)
    (tmp_path / "license" / "license.lic").write_text("{ broken", encoding="utf-8")
    mgr = _mgr(tmp_path, vendor, enforced=True)
    assert mgr.license is None and mgr.reason and mgr.edition == "community"


def test_manager_custom_license_path(tmp_path, vendor):
    p = tmp_path / "somewhere" / "my.lic"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(make(vendor)), encoding="utf-8")
    mgr = _mgr(tmp_path, vendor, enforced=True, license_path=str(p))
    assert mgr.licensed


# --------------------------------------------------------------------------- security scenarios
def test_downgrade_then_resign_requires_vendor_key(vendor):
    """An attacker can edit the JSON, but cannot re-sign without the vendor private key."""
    signed = make(vendor, edition="community")
    signed["edition"] = "enterprise"
    attacker_priv, _ = L.new_vendor_key()
    resigned = L.sign_license({k: v for k, v in signed.items() if k != "signature"}, attacker_priv)
    with pytest.raises(L.LicenseError):                 # signed, but by an untrusted key
        L.License.parse(resigned, vendor["keys"])


def test_feature_escalation_blocked(vendor):
    signed = make(vendor, edition="community", features=["core"])
    signed["features"] = ["core", "siem", "cloud", "scale_out"]
    with pytest.raises(L.LicenseError):
        L.License.parse(signed, vendor["keys"])


def test_install_does_not_execute_or_leave_path(tmp_path, vendor):
    """read_license_file only reads the given file; it never writes next to the source."""
    src = tmp_path / "src.lic"
    src.write_text(json.dumps(make(vendor)), encoding="utf-8")
    L.read_license_file(src)
    assert list(tmp_path.iterdir()) == [src]            # nothing created beside it


def test_dos_deeply_nested_json_is_bounded(tmp_path):
    p = tmp_path / "nested.lic"
    p.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")   # within size cap, but not an object
    with pytest.raises(L.LicenseError):
        L.read_license_file(p)


def test_empty_file_rejected(tmp_path):
    p = tmp_path / "empty.lic"
    p.write_bytes(b"")
    with pytest.raises(L.LicenseError):
        L.read_license_file(p)


# --------------------------------------------------------------------------- CLI
def _run(capsys, *argv):
    from ala.cli import main
    rc = main(list(argv))
    out = capsys.readouterr().out
    return rc, out


def test_cli_keygen_and_issue_and_verify(tmp_path, capsys):
    keydir = tmp_path / "keys"
    rc, out = _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "keygen", "--out", str(keydir))
    assert rc == 0 and (keydir / "vendor-private.key").exists() and (keydir / "vendor-public.pem").exists()

    lic = tmp_path / "out.lic"
    rc, _ = _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "issue",
                 "--key", str(keydir / "vendor-private.key"), "--licensee", "Acme", "--edition", "enterprise",
                 "--days", "30", "--out", str(lic))
    assert rc == 0 and lic.exists()

    # verify needs the matching public key trusted via config; use ALA__ env override
    import os
    pub = (keydir / "vendor-public.pem").read_text(encoding="utf-8")
    os.environ["ALA__SECURITY__LICENSE_KEYS"] = json.dumps([pub])
    try:
        rc, out = _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "verify", str(lic))
    finally:
        del os.environ["ALA__SECURITY__LICENSE_KEYS"]
    assert rc == 0 and json.loads(out)["licensee"] == "Acme"


def test_cli_fingerprint(tmp_path, capsys):
    rc, out = _run(capsys, "--data-dir", str(tmp_path), "license", "fingerprint")
    assert rc == 0 and out.strip().count("-") == 3


def test_cli_issue_requires_key_and_licensee(tmp_path, capsys):
    from ala.cli import main
    with pytest.raises(SystemExit):
        main(["--data-dir", str(tmp_path), "license", "issue"])


def test_cli_verify_rejects_unknown_key(tmp_path, capsys):
    """A licence signed by a key not in the trust set fails the CLI too."""
    priv, _ = L.new_vendor_key()
    lic = tmp_path / "pirate.lic"
    lic.write_text(json.dumps(L.sign_license(L.issue_license("Pirate"), priv)), encoding="utf-8")
    from ala.cli import main
    with pytest.raises(SystemExit):
        main(["--data-dir", str(tmp_path), "license", "verify", str(lic)])


def test_cli_show_default_unlicensed(tmp_path, capsys):
    rc, out = _run(capsys, "--data-dir", str(tmp_path), "license", "show")
    data = json.loads(out)
    assert rc == 0 and data["enforced"] is False and data["licensed"] is False


def test_cli_install_then_show(tmp_path, capsys):
    import os
    keydir = tmp_path / "keys"
    _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "keygen", "--out", str(keydir))
    lic = tmp_path / "e.lic"
    _run(capsys, "license", "issue", "--key", str(keydir / "vendor-private.key"),
         "--licensee", "Acme", "--out", str(lic))
    pub = (keydir / "vendor-public.pem").read_text(encoding="utf-8")
    os.environ["ALA__SECURITY__LICENSE_KEYS"] = json.dumps([pub])
    try:
        rc, _ = _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "install", str(lic))
        assert rc == 0
        rc, out = _run(capsys, "--data-dir", str(tmp_path / "dd"), "license", "show")
        assert json.loads(out)["licensee"] == "Acme"
    finally:
        del os.environ["ALA__SECURITY__LICENSE_KEYS"]


# --------------------------------------------------------------------------- enforcement integration (AppContext)
def _lic_ctx(directory, vendor, signed=None, **sec):
    """A full AppContext with a vendor key trusted and (optionally) a licence installed."""
    from conftest import build_ctx
    if signed is not None:
        _install(directory, signed)
    sec.setdefault("license_keys", [vendor["pub"]])
    return build_ctx(directory, security=sec)


def test_ctx_default_has_license_manager(ctx):
    assert hasattr(ctx, "license") and not ctx.license.enforced


def test_ctx_enforced_community_blocks_second_tenant(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor, license_enforcement=True)
    try:
        c.store.create_tenant("t-extra", "Extra")      # now 2 tenants exist (default + this)
        with pytest.raises(L.LicenseError):
            c.check_new_tenant()
    finally:
        c.store.close()


def test_ctx_enterprise_allows_tenants(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor, make(vendor, edition="enterprise"), license_enforcement=True)
    try:
        for i in range(5):
            c.store.create_tenant(f"t{i}", f"T{i}")
        c.check_new_tenant()                            # unlimited -> fine
    finally:
        c.store.close()


def test_ctx_enforcement_off_never_blocks_tenants(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor)
    try:
        for i in range(10):
            c.store.create_tenant(f"t{i}", f"T{i}")
        c.check_new_tenant()
    finally:
        c.store.close()


def test_ctx_require_license_refuses_to_start(tmp_path, vendor):
    from conftest import build_ctx
    with pytest.raises(RuntimeError, match="licence"):
        build_ctx(tmp_path, security={"require_license": True, "license_keys": [vendor["pub"]]})


def test_ctx_require_license_starts_with_valid(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor, make(vendor, host_ids=[L.machine_fingerprint(tmp_path)]), require_license=True)
    try:
        assert c.license.licensed
    finally:
        c.store.close()


def test_ctx_siem_apply_gated(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor, license_enforcement=True)     # community: no siem
    try:
        with pytest.raises(L.LicenseError, match="siem"):
            c.siem.apply("default", "row", {}, restart=False)
    finally:
        c.store.close()


def test_ctx_siem_apply_allowed_with_feature(tmp_path, vendor):
    c = _lic_ctx(tmp_path, vendor, make(vendor, edition="enterprise"), license_enforcement=True)
    try:
        # feature check passes; it then fails later for a missing integration row, not for the licence
        with pytest.raises(Exception) as ei:
            c.siem.apply("default", "no-such-row", {}, restart=False)
        assert not isinstance(ei.value, L.LicenseError)
    finally:
        c.store.close()


def test_ctx_dev_mode_never_enforces(tmp_path, vendor):
    from conftest import build_ctx
    c = build_ctx(tmp_path, environment="dev", security={"license_enforcement": True, "license_keys": [vendor["pub"]]})
    try:
        assert not c.license.enforced and c.license.has_feature("siem")
    finally:
        c.store.close()
