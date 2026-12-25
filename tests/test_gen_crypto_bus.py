"""Generated property tests: tenant encryption, signatures, pseudonyms, MACs, the encrypted bus codec and
partitioning.

Each case is seeded from its test ID, so a failure reproduces exactly. The properties are the security
contract the rest of ALA relies on:

* decrypt(encrypt(x)) == x, and any other tenant, AAD, truncation or byte flip fails with CryptoError only;
* signatures verify for the signed document and for nothing else;
* pseudonyms are deterministic, case-insensitive and tenant-separated;
* a bus message decodes to exactly what was sent or raises BusError/CryptoError, never to something else;
* partition_for is total, in range and stable for any routing key.
"""
from __future__ import annotations

import base64
import json
import random
import re
import string

import pytest

from ala.pipeline.bus import BusError, decode_payload, encode_payload
from ala.pipeline.stages import partition_for
from ala.security.crypto import CryptoError, KeyManager
from ala.util.jsonutil import dumps
from ala.util.text import scrub_surrogates

KEYS = KeyManager(b"generated-tests-master-key-0123456789")
OTHER = KeyManager(b"a-completely-different-master-key-xyz")

N_ROUNDTRIP = 300
N_GARBAGE = 150
N_SIGN = 200
N_PSEUDO = 150
N_MAC = 100
N_BUS = 250
N_PART = 200


def _rng(kind: str, seed: int) -> random.Random:
    return random.Random(f"{kind}:{seed}")


def _tenant(rng: random.Random) -> str:
    return "".join(rng.choice(string.ascii_lowercase + string.digits + "-") for _ in range(rng.randint(1, 24)))


def _text(rng: random.Random, n: int | None = None) -> str:
    """Printable ASCII, other scripts, emoji, controls and the odd lone surrogate."""
    pools = [string.printable, "äöüßéèçñ", "日本語中文한국어", "😀🔥🛡️", "\x00\x01\x1b\x7f", "\u202e\u2066\u200b",
             "\ud800\udfff"]
    n = rng.randint(0, 200) if n is None else n
    return "".join(rng.choice(rng.choice(pools)) for _ in range(n))


def _plaintext(rng: random.Random) -> bytes | str:
    if rng.random() < 0.5:
        return bytes(rng.randrange(256) for _ in range(rng.choice([0, 1, 15, 16, 17, rng.randint(0, 3000)])))
    return _text(rng)


def _as_bytes(p: bytes | str) -> bytes:
    return p if isinstance(p, bytes) else scrub_surrogates(p).encode("utf-8")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _json_value(rng: random.Random, depth: int = 0):
    r = rng.random()
    if depth > 3 or r < 0.3:
        return rng.choice([None, True, False, rng.randint(-2 ** 40, 2 ** 40), round(rng.uniform(-1e6, 1e6), 3),
                           _text(rng, rng.randint(0, 30))])
    if r < 0.65:
        return [_json_value(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    return {_text(rng, rng.randint(1, 12)): _json_value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


# ------------------------------------------------------------------ encryption
@pytest.mark.parametrize("seed", range(N_ROUNDTRIP))
def test_encryption_roundtrip_and_tamper_resistance(seed):
    rng = _rng("enc", seed)
    tenant, aad = _tenant(rng), bytes(rng.randrange(256) for _ in range(rng.randint(0, 40)))
    plain = _plaintext(rng)
    token = KEYS.encrypt(tenant, plain, aad=aad)
    assert token.startswith("v1.") and re.fullmatch(r"v1\.[A-Za-z0-9_-]+", token)
    assert KEYS.decrypt(tenant, token, aad=aad) == _as_bytes(plain)
    # fresh nonce every time: equal plaintexts never give equal ciphertexts
    assert KEYS.encrypt(tenant, plain, aad=aad) != token
    # the wrong tenant, AAD or master key never decrypts
    with pytest.raises(CryptoError):
        KEYS.decrypt(tenant + "x", token, aad=aad)
    with pytest.raises(CryptoError):
        KEYS.decrypt(tenant, token, aad=aad + b"!")
    with pytest.raises(CryptoError):
        OTHER.decrypt(tenant, token, aad=aad)
    # any byte flip or truncation of the sealed blob is detected
    blob = bytearray(_b64d(token[3:]))
    i = rng.randrange(len(blob))
    blob[i] ^= 1 << rng.randrange(8)
    with pytest.raises(CryptoError):
        KEYS.decrypt(tenant, "v1." + _b64e(bytes(blob)), aad=aad)
    cut = _b64d(token[3:])[: rng.randrange(len(blob))]
    with pytest.raises(CryptoError):
        KEYS.decrypt(tenant, "v1." + _b64e(cut), aad=aad)


@pytest.mark.parametrize("seed", range(N_GARBAGE))
def test_garbage_ciphertext_fails_closed_with_crypto_error(seed):
    rng = _rng("garbage", seed)
    kind = seed % 5
    if kind == 0:
        token = "v1." + "".join(rng.choice(string.ascii_letters + string.digits + "-_") for _ in range(rng.randint(0, 90)))
    elif kind == 1:
        token = "v1." + _text(rng, rng.randint(0, 60))
    elif kind == 2:
        token = _text(rng, rng.randint(0, 60))
    elif kind == 3:
        token = "v1." + _b64e(bytes(rng.randrange(256) for _ in range(rng.randint(0, 40))))
    else:
        token = rng.choice(["v1.", "v1.=", "v1.====", "v2.AAAA", "V1.AAAA", "v1.AAAA.AAAA", "v1.\x00", "v1.%%%%"])
    try:
        out = KEYS.decrypt("t", token)
    except CryptoError:
        return
    pytest.fail(f"garbage token {token!r} decrypted to {out!r}")


# ------------------------------------------------------------------ signatures
@pytest.mark.parametrize("seed", range(N_SIGN))
def test_signatures_bind_document_tenant_and_key(seed):
    rng = _rng("sign", seed)
    tenant = _tenant(rng)
    doc = {"id": f"doc-{seed}", "score": rng.randint(0, 100), "body": _json_value(rng)}
    sig = KEYS.sign(tenant, doc)
    assert re.fullmatch(r"ed25519:[0-9a-f]{16}:[A-Za-z0-9_-]+", sig)
    assert KEYS.verify(tenant, doc, sig)
    assert KEYS.verify(tenant, dict(doc, signature=sig), sig), "the signature field itself is not signed"
    assert KEYS.verify(tenant, dict(reversed(list(doc.items()))), sig), "key order must not matter"
    assert not KEYS.verify(tenant + "x", doc, sig)
    assert not OTHER.verify(tenant, doc, sig)
    assert not KEYS.verify(tenant, dict(doc, score=doc["score"] + 1), sig)
    assert not KEYS.verify(tenant, dict(doc, extra=True), sig)
    # mangled or foreign-shaped signatures are rejected, never raise
    _, kid, raw = sig.split(":", 2)
    raw_b = bytearray(_b64d(raw))
    raw_b[rng.randrange(len(raw_b))] ^= 1 << rng.randrange(8)
    for bad in (None, "", "ed25519:", f"ed25519:{kid}", f"ed25519:{kid}:", f"ed25519:{kid}:{_b64e(bytes(raw_b))}",
                f"ed25519:{'0' * 16}:{raw}", f"rsa:{kid}:{raw}", sig + "A", sig[:-2], _text(rng, 20), 12345, b"x",
                ["ed25519", kid, raw]):
        assert KEYS.verify(tenant, doc, bad) is False, bad


@pytest.mark.parametrize("seed", range(N_PSEUDO))
def test_pseudonyms_are_deterministic_case_insensitive_and_tenant_separated(seed):
    rng = _rng("pseudo", seed)
    tenant = _tenant(rng)
    kind = rng.choice(["user", "ip", "host", "email", "k"])
    value = rng.choice([_text(rng, rng.randint(1, 40)), rng.randint(0, 10 ** 9), f"10.{seed % 256}.0.1"])
    p = KEYS.pseudonymize(tenant, kind, value)
    assert re.fullmatch(rf"{re.escape(kind[:4])}_[0-9a-f]{{16}}", p)
    assert KEYS.pseudonymize(tenant, kind, value) == p
    assert KEYS.pseudonymize(tenant, kind, str(value).upper()) == KEYS.pseudonymize(tenant, kind, str(value).lower())
    assert KEYS.pseudonymize(tenant + "x", kind, value) != p
    assert OTHER.pseudonymize(tenant, kind, value) != p
    assert KEYS.pseudonymize(tenant, kind, str(value) + "1") != p


@pytest.mark.parametrize("seed", range(N_MAC))
def test_macs_verify_only_their_own_data(seed):
    rng = _rng("mac", seed)
    purpose, tenant = rng.choice(["webhook", "csrf", "export", "cursor"]), _tenant(rng)
    data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 300)))
    tag = KEYS.mac(purpose, data, tenant)
    assert re.fullmatch(r"[0-9a-f]{64}", tag)
    assert KEYS.verify_mac(purpose, data, tag, tenant)
    assert not KEYS.verify_mac(purpose, data + b"\x00", tag, tenant)
    assert not KEYS.verify_mac(purpose + "2", data, tag, tenant)
    assert not KEYS.verify_mac(purpose, data, tag, tenant + "x")
    assert not KEYS.verify_mac(purpose, data, tag[:-1] + ("0" if tag[-1] != "0" else "1"), tenant)
    assert not KEYS.verify_mac(purpose, data, "", tenant)


# ------------------------------------------------------------------ bus codec
@pytest.mark.parametrize("seed", range(N_BUS))
def test_bus_payload_roundtrip_and_tamper(seed):
    rng = _rng("bus", seed)
    tenant = _tenant(rng)
    topic = rng.choice(["ala.items", "ala.candidates", "prod.items"])
    obj = {"tenant": tenant, "kind": "item", "rk": _text(rng, 20), "payload": _json_value(rng)}
    expected = (tenant, json.loads(scrub_surrogates(dumps(obj))))  # lone surrogates travel as U+FFFD
    wire = encode_payload(KEYS, topic, tenant, obj)
    assert wire[:1] == b"E"
    if len(obj["rk"]) >= 8:
        assert obj["rk"].encode("utf-8", "surrogatepass") not in wire, "routing key leaked in clear text"
    assert decode_payload(KEYS, topic, wire) == expected
    # another topic (AAD), another master key, or a plaintext message is refused
    with pytest.raises((BusError, CryptoError)):
        decode_payload(KEYS, topic + ".x", wire)
    with pytest.raises((BusError, CryptoError)):
        decode_payload(OTHER, topic, wire)
    plain = encode_payload(KEYS, topic, tenant, obj, encrypt=False)
    with pytest.raises(BusError):
        decode_payload(KEYS, topic, plain)
    assert decode_payload(KEYS, topic, plain, require_encrypted=False) == expected
    # swapping the clear-text tenant header must not let tenant B's consumer accept tenant A's data
    other_tenant = tenant + "b"
    swapped = b"E" + other_tenant.encode() + b"\x1f" + wire.split(b"\x1f", 1)[1]
    with pytest.raises((BusError, CryptoError)):
        decode_payload(KEYS, topic, swapped)
    # random corruption: either rejected, or (when it only touched unused base64 bits) identical
    for _ in range(4):
        buf = bytearray(wire)
        op = rng.random()
        if op < 0.6:
            i = rng.randrange(len(buf))
            buf[i] = rng.randrange(256)
        elif op < 0.8:
            buf = buf[: rng.randrange(len(buf))]
        else:
            buf.insert(rng.randrange(len(buf) + 1), rng.randrange(256))
        try:
            got = decode_payload(KEYS, topic, bytes(buf))
        except (BusError, CryptoError):
            continue
        assert got == expected, "a corrupted bus message decoded to different content"


def test_bus_refuses_tenant_ids_that_break_framing():
    with pytest.raises(BusError):
        encode_payload(KEYS, "ala.items", "a\x1fb", {"tenant": "a\x1fb"})


# ------------------------------------------------------------------ partitioning
@pytest.mark.parametrize("seed", range(N_PART))
def test_partition_for_is_total_in_range_and_stable(seed):
    rng = _rng("part", seed)
    parts = rng.choice([1, 2, 3, 6, 12, 64, 1000])
    keys = [_text(rng, rng.randint(0, 50)) for _ in range(30)]
    got = [partition_for(k, parts) for k in keys]
    assert all(isinstance(p, int) and 0 <= p < parts for p in got)
    assert got == [partition_for(k, parts) for k in keys], "partitioning must be deterministic"
    if parts == 1:
        assert set(got) == {0}


def test_partition_for_spreads_keys_evenly():
    counts = [0] * 12
    for i in range(12000):
        counts[partition_for(f"host-{i}", 12)] += 1
    assert min(counts) > 800 and max(counts) < 1200, counts
