"""Login accounts: encrypted at rest with hybrid post-quantum key wrapping, and created through a sign-up that lets nobody in
by themselves."""
from __future__ import annotations

import base64
import json
import random
import re
import string
import threading
from pathlib import Path

import pytest
from conftest import build_ctx
from consolekit import PW, session
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text

from ala.accounts import SignupError, check_form
from ala.api.app import create_app
from ala.security.crypto import CryptoError, KeyManager
from ala.security.passwords import hash_password, verify_password
from ala.security.vault import _CT_LEN, UNREADABLE, HybridKEM, Vault, _b64d, _b64e
from ala.store import Store

K1, K2 = KeyManager(b"accounts-tests-master-key-000001"), KeyManager(b"accounts-tests-master-key-000002")
V1, V2 = Vault(K1), Vault(K2)
GOOD = "Violet-Harbour-Lantern-42"


# =================================================================== the cryptography
def test_the_wrapped_key_is_really_ml_kem_1024_and_x25519():
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
    m = MLKEM1024PrivateKey.from_seed_bytes(K1.derive("_accounts", "mlkem1024", 64))
    assert len(m.public_key().public_bytes_raw()) == 1568                      # FIPS 203, category 5
    dek, token = V1.new_key("t", "u")
    blob = _b64d(token.split(".")[2])
    assert _CT_LEN == 1568 and len(blob) == 32 + 1568 + 48 and len(dek) == 32
    assert len(m.decapsulate(blob[32:32 + 1568])) == 32                        # a genuine ML-KEM ciphertext
    assert V1.open_key("t", "u", token) == dek


def test_both_halves_are_needed():
    """Knowing only the classical or only the post-quantum private key does not open an account."""
    x, m = K1.derive("_accounts", "x25519"), K1.derive("_accounts", "mlkem1024", 64)
    token = HybridKEM(x, m).wrap(b"k" * 32, b"ctx")
    for xs, ms in ((x, K2.derive("_accounts", "mlkem1024", 64)), (K2.derive("_accounts", "x25519"), m)):
        half = HybridKEM(xs, ms)
        half.key_id = token.split(".")[1]                                      # pretend it is the right key
        half._pubs = HybridKEM(x, m)._pubs                                     # public keys are public
        with pytest.raises(CryptoError):
            half.unwrap(token, b"ctx")
    assert HybridKEM(x, m).unwrap(token, b"ctx") == b"k" * 32


@pytest.mark.parametrize("seed", range(120))
def test_a_changed_wrapped_key_is_refused(seed):
    rng = random.Random(f"wrap:{seed}")
    _, token = V1.new_key("t", "u")
    head, kid, body = token.split(".")
    blob = bytearray(_b64d(body))
    part = seed % 3                                                            # X25519 share, ML-KEM ciphertext, sealed key
    pos = [rng.randrange(0, 31), rng.randrange(32, 1600), rng.randrange(1600, 1648)][part]
    blob[pos] ^= 1 << rng.randrange(8)
    with pytest.raises(CryptoError):
        V1.open_key("t", "u", f"{head}.{kid}.{_b64e(bytes(blob))}")


@pytest.mark.parametrize("size", [1, 2, 3])
def test_no_change_of_the_last_character_goes_unnoticed(size):
    """Base64 ignores the unused bits of its last character, so three changes in sixteen used to pass."""
    dek, wrapped = V1.new_key("t", "u")
    field, name, doc = V1.seal_field(dek, "t", "u", "email", "x" * size), V1.seal_name("c", "x" * size), V1.seal_doc("c", "x" * size)
    for c in string.ascii_letters + string.digits + "-_":
        for token, opened in ((wrapped, lambda t: V1.open_key("t", "u", t)), (field, lambda t: V1.open_field(dek, "t", "u", "email", t))):
            if c != token[-1]:
                with pytest.raises(CryptoError):
                    opened(token[:-1] + c)
        assert c == name[-1] or V1.open_name("c", name[:-1] + c) == UNREADABLE
        assert c == doc[-1] or V1.open_doc("c", doc[:-1] + c) == {"error": UNREADABLE}
    assert (V1.open_name("c", name), V1.open_doc("c", doc)) == ("x" * size, "x" * size)


@pytest.mark.parametrize("token", ["", "x", "pqh1.", "pqh1.a.b", "pqh1..", "pqh1.%s.AAAA" % V1.key_id, "pqh2.a.b", None, 5, "pqh1.a.b.c"])
def test_malformed_wrapped_keys_are_refused(token):
    with pytest.raises(CryptoError):
        V1.open_key("t", "u", token)


@pytest.mark.parametrize("seed", range(60))
def test_account_fields_round_trip_and_are_bound_to_their_place(seed):
    rng = random.Random(f"field:{seed}")
    pool = string.printable + "\u00e9\u4e2d\u0416\U0001f600\u200b"
    value = "".join(rng.choice(pool) for _ in range(rng.randint(0, 200)))
    dek, wrapped = V1.new_key("t", "u1")
    sealed = V1.seal_field(dek, "t", "u1", "email", value)
    assert V1.open_field(dek, "t", "u1", "email", sealed) == value and sealed != V1.seal_field(dek, "t", "u1", "email", value)
    if len(value) > 6:
        assert value not in sealed
    for tenant, uid, name in (("t2", "u1", "email"), ("t", "u2", "email"), ("t", "u1", "username")):
        with pytest.raises(CryptoError):
            V1.open_field(dek, tenant, uid, name, sealed)
    for t, u in (("t2", "u1"), ("t", "u2")):
        with pytest.raises(CryptoError):
            V1.open_key(t, u, wrapped)
    with pytest.raises(CryptoError):
        V2.open_key("t", "u1", wrapped)
    blob = bytearray(_b64d(sealed[3:]))
    blob[rng.randrange(len(blob))] ^= 1
    with pytest.raises(CryptoError):
        V1.open_field(dek, "t", "u1", "email", "f1." + _b64e(bytes(blob)))
    with pytest.raises(CryptoError):
        V1.open_field(dek, "t", "u1", "email", value or "plain")


@pytest.mark.parametrize("seed", range(40))
def test_names_and_documents_in_other_tables(seed):
    rng = random.Random(f"name:{seed}")
    name = "".join(rng.choice(string.ascii_letters + ".@-\u00fc") for _ in range(rng.randint(1, 60)))
    a = V1.seal_name("audit.actor", name)
    assert a == V1.seal_name("audit.actor", name) and a != V1.seal_name("x.assignee", name) and a != V2.seal_name("audit.actor", name)
    assert V1.open_name("audit.actor", a) == name and V1.open_name("x.assignee", a) == V2.open_name("audit.actor", a) == UNREADABLE
    doc = {"who": name, "n": [1, None, True, {"\u00e9": 1.5}]}
    d = V1.seal_doc("audit.details", doc)
    assert V1.open_doc("audit.details", d) == doc and d != V1.seal_doc("audit.details", doc)
    assert V2.open_doc("audit.details", d) == V1.open_doc("other", d) == {"error": UNREADABLE}


def test_the_lookup_index_says_nothing_and_ignores_case():
    a = V1.index("username", "t", "Alice.Smith")
    assert a == V1.index("username", "t", " alice.SMITH ") == V1.index("username", "t", "\uff41lice.smith")
    others = {V1.index("username", "t2", "alice.smith"), V1.index("email", "t", "alice.smith"), V2.index("username", "t", "alice.smith"),
              V1.index("username", "t", "alice.smith", exact=True)}
    assert a not in others and len(others) == 4 and re.fullmatch("[0-9a-f]{64}", a)


def test_passwords_cannot_be_decrypted_only_checked(tmp_path):
    ctx = build_ctx(tmp_path)
    u = ctx.store.create_user(tenant_id="default", username="zelda", email="z@example.org", password_hash=hash_password(GOOD), roles=["analyst"])
    row = ctx.store.get_user(u["id"])
    assert row["password_hash"].startswith("scrypt") and GOOD not in json.dumps(row, default=str)
    assert verify_password(GOOD, row["password_hash"]) and not verify_password(GOOD + "x", row["password_hash"])
    ctx.close()


# =================================================================== nothing readable on disk
PATTERN = """title: Written by yolanda_petrov
id: yp-1
author: yolanda_petrov (y.petrov@mail-two.example)
logsource: {product: linux}
detection:
  sel: {user.name: mallory}
  condition: sel
level: low
"""


def everything_on_disk(folder: Path) -> bytes:
    return b"\n".join(p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file())


def forms(value: str) -> list[bytes]:
    raw = value.encode()
    b64 = [base64.b64encode(b"x" * i + raw)[4 if i else 0:].rstrip(b"=")[:-2] for i in range(3)]
    return [raw, raw.lower(), raw.upper(), value.encode("utf-16-le"), raw.hex().encode(), *[b for b in b64 if len(b) > 8]]


def test_login_data_never_reaches_the_disk_in_the_clear(tmp_path):
    """Use the product as people do, then search every file it wrote, in several encodings."""
    ctx = build_ctx(tmp_path, security={"signup": "approval", "login_rate_per_minute": 10_000, "signup_rate_per_hour": 1000, "require_mfa_roles": []})
    app = create_app(ctx)
    c = TestClient(app)
    people = {"quentin.varga": "quentin.varga@mail-one.example", "yolanda_petrov": "y.petrov@mail-two.example"}
    r = c.post("/api/v1/auth/signup", json={"username": "quentin.varga", "email": people["quentin.varga"], "password": GOOD,
                                             "setup_code": ctx_code(ctx)})
    assert r.status_code == 202, r.text
    boss = session_as(app, "quentin.varga", GOOD)
    assert c.post("/api/v1/auth/signup", json={"username": "yolanda_petrov", "email": people["yolanda_petrov"], "password": GOOD}).status_code == 202
    rid = boss.get("/api/v1/signups").json()[0]["id"]
    assert boss.post(f"/api/v1/signups/{rid}/approve", json={"roles": ["analyst"]}).status_code == 200
    ana = session_as(app, "yolanda_petrov", GOOD)
    from ala.parsers import RawRecord
    ctx.engine.process([RawRecord("default", "l", "linux", f"Nov 26 10:00:{i:02d} web-01 sshd[1]: Failed password for root from 203.0.113.7 port {i} ssh2")
                        for i in range(30)])
    ctx.engine.flush()
    inc = ana.get("/api/v1/incidents").json()[0]["id"]
    det = ana.get(f"/api/v1/incidents/{inc}").json()["detections"][0]["id"]
    ack = {"acknowledged": True}
    did = [
        ana.post(f"/api/v1/incidents/{inc}/status", json={"status": "open", "assignee": "yolanda_petrov"}),
        boss.post(f"/api/v1/incidents/{inc}/breach", json={"summary": "declared by quentin.varga"}),
        ana.post(f"/api/v1/detections/{det}/verdict", json={"label": "true_positive", "comment": "checked by yolanda_petrov"}),
        ana.post("/api/v1/suppressions", json={"entity_type": "host", "entity_value": "web-09", "reason": "asked by quentin.varga", "days": 3}),
        ana.post("/api/v1/assistant/ask", json={"question": f"assign {inc} to yolanda_petrov, tell y.petrov@mail-two.example"}),
        boss.post("/api/v1/tokens", json={"name": "ci", "roles": ["ingest"], "days": 3}),
        boss.post("/api/v1/integrations", json={"kind": "in.elastic", "name": "es", "config": {"url": "https://10.1.1.1:9200"}, "secrets": {"api_key": "k-123456789"}}),
        boss.post("/api/v1/compliance/reports", json={"framework": "iso27001_2022", "start": "2026-11-01", "end": "2026-12-31"}),
        boss.post("/api/v1/patterns", json={"yaml": PATTERN, "status": "draft"}),
        c.post("/api/v1/auth/login", json={"username": "yolanda_petrov", "password": "a-wrong-one"}),
        boss.get("/api/v1/compliance/audit"), boss.get("/api/v1/changes"), ana.get("/api/v1/auth/me"),
        ana.post("/api/v1/auth/password", json={"current": GOOD, "new": GOOD + "-new"})]
    changes = boss.get("/api/v1/changes").json()
    rows = changes if isinstance(changes, list) else changes["changes"]
    did.append(boss.post(f"/api/v1/changes/{rows[0]['id']}/rollback", json={"reason": "quentin.varga says so", **ack}))
    assert all(r.status_code < 500 for r in did), [(r.request.url.path, r.status_code) for r in did if r.status_code >= 500]
    assert [(str(r.request.url.path), r.status_code, r.text) for r in did if r.status_code >= 300] == [
        ("/api/v1/auth/login", 401, WRONG)]
    assert ctx.audit.verify("default")["valid"]
    hashes = [u["password_hash"] for u in ctx.store.list_users("default")]
    ctx.engine.checkpoint(snapshot=True)
    ctx.close()

    disk = everything_on_disk(tmp_path)
    assert len(disk) > 100_000
    secrets = [*people, *people.values(), GOOD, GOOD + "-new", *hashes, "k-123456789", "mail-one", "mail-two"]
    for s in secrets:
        for f in forms(s):
            assert f not in disk, f"{s!r} is on disk as {f[:40]!r} near {disk[max(0, disk.find(f) - 60):disk.find(f) + 40]!r}"
    assert b"scrypt$" not in disk and b"pqh1." in disk


WRONG = '{"detail":"wrong username or password, or the account is locked for a while after too many attempts"}'


def ctx_code(ctx):
    from ala.accounts import Accounts
    return Accounts(ctx).setup_code()


def session_as(app, username, password):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    c.headers["x-ala-csrf"] = r.json()["csrf"]
    return c


def test_swapped_or_altered_rows_are_refused(tmp_path):
    """Someone who can write to the database file cannot turn one account into another."""
    ctx = build_ctx(tmp_path)
    s = ctx.store
    a = s.create_user(tenant_id="default", username="low", password_hash=hash_password(GOOD), roles=["read_only"])
    b = s.create_user(tenant_id="default", username="high", password_hash=hash_password("Other-Password-77-x"), roles=["admin"])
    for cols in ("password_hash", "password_hash, key", "username", "mfa_secret, key, password_hash, username"):
        with s.engine.begin() as c:
            saved = dict(c.execute(text("SELECT * FROM accounts WHERE id=:b"), {"b": b["id"]}).mappings().one())
            for col in cols.split(", "):
                c.execute(text(f"UPDATE accounts SET {col}=(SELECT {col} FROM accounts WHERE id=:a) WHERE id=:b"), {"a": a["id"], "b": b["id"]})
        u = None
        try:
            u = s.get_user(b["id"])
        except CryptoError:
            pass
        assert u is None or not verify_password(GOOD, u["password_hash"] or "scrypt$x"), cols
        with s.engine.begin() as c:
            c.execute(text("UPDATE accounts SET password_hash=:password_hash, key=:key, username=:username, mfa_secret=:mfa_secret WHERE id=:id"), saved)
    assert s.get_user(b["id"])["username"] == "high"
    ctx.close()


def test_another_master_key_is_refused_at_start(tmp_path):
    url = f"sqlite:///{(tmp_path / 'a.db').as_posix()}"
    s = Store(url, keys=K1)
    s.create_user(tenant_id="default", username="amy", password_hash="scrypt$x", roles=["admin"])
    s.close()
    with pytest.raises(CryptoError, match="master key does not belong"):
        Store(url, keys=K2)
    s = Store(url, keys=K1)
    assert s.find_user("default", "AMY")["username"] == "amy"
    s.close()


# =================================================================== databases from before encryption
OLD_USERS = """CREATE TABLE users (id VARCHAR(40) PRIMARY KEY, tenant_id VARCHAR(64) NOT NULL, username VARCHAR(128) NOT NULL, email VARCHAR(255),
 password_hash VARCHAR(255), roles JSON NOT NULL, mfa_secret VARCHAR(255), mfa_enabled BOOLEAN, mfa_last_step INTEGER, disabled BOOLEAN,
 failed_attempts INTEGER, locked_until VARCHAR(32), created_at VARCHAR(32), last_login VARCHAR(32), UNIQUE (tenant_id, username))"""


def old_database(folder: Path | None, url: str = "") -> tuple[str, list[dict]]:
    url = url or f"sqlite:///{(folder / 'ala.db').as_posix()}"
    s = Store(url)                                                             # no keys: writes plain values, as the old version did
    people = [{"id": f"usr-{i}", "tenant_id": "default" if i < 5 else "acme", "username": n, "email": f"{n.lower()}@old.example", "password_hash": hash_password(GOOD),
               "roles": json.dumps(["admin"] if i == 0 else ["analyst"]), "mfa_secret": "v1.sealed-by-keys" if i == 0 else None, "mfa_enabled": i == 0,
               "mfa_last_step": 7, "disabled": i == 2, "failed_attempts": i, "locked_until": None, "created_at": f"2026-01-0{i + 1}T00:00:00Z", "last_login": None}
              for i, n in enumerate(["ophelia.kent", "Bartholomew", "bartholomew", "lucinda", "ferdinand", "ophelia.kent"])]
    pg = s.engine.dialect.name == "postgresql"
    with s.engine.begin() as c:
        c.execute(text(OLD_USERS))
        if pg:                                                                 # the old limits, too short for encrypted names
            for table, col, size in (("verdicts", "analyst", 128), ("suppressions", "created_by", 128), ("audit_log", "actor", 128), ("api_tokens", "name", 200)):
                c.execute(text(f"ALTER TABLE {table} ALTER COLUMN {col} TYPE VARCHAR({size})"))
        for p in people:
            slots = ", ".join("CAST(:roles AS JSON)" if k == "roles" and pg else ":" + k for k in p)
            c.execute(text(f"INSERT INTO users ({', '.join(p)}) VALUES ({slots})"), p)
    s.add_verdict(tenant_id="default", detection_id="d", incident_id=None, analyst="ophelia.kent", label="false_positive", comment="by ophelia.kent")
    s.add_suppression(tenant_id="default", entity_type="host", entity_value="h", technique=None, rule_id=None, reason="x", created_by="lucinda",
                      expires_at="2027-01-01T00:00:00Z")
    s.close()
    return url, people


@pytest.mark.parametrize("moment", ["copying the same account", "just finished", "between two looks"])
def test_another_server_upgrading_at_the_same_moment(tmp_path, monkeypatch, moment):
    """Forces each unlucky timing, instead of hoping that threads produce it."""
    from ala.store import upgrade
    url, people = old_database(tmp_path)
    real = Store.create_user

    def create_user(self, **kw):
        if moment == "copying the same account" and "name_index" in kw:       # the other server is a moment earlier
            real(self, **kw)
        made = real(self, **kw)
        if moment == "just finished" and kw["id"] == "usr-1":                  # it has dropped the old table, and the person
            with self.engine.begin() as c:                                     # has already changed the password
                c.execute(text("DROP TABLE users"))
            self.update_user("usr-1", password_hash="changed-since")
        return made
    if moment == "between two looks":
        Store(url, keys=K1).close()
        looks = []

        class Stale:
            def __init__(self, engine):
                self.real = inspect(engine)

            def has_table(self, name):
                looks.append(name)
                return len(looks) == 1 or self.real.has_table(name)

            def __getattr__(self, name):
                return getattr(self.real, name)
        monkeypatch.setattr(upgrade, "inspect", Stale)
        s = Store(url, keys=K1)
        s.kv_set(*upgrade.MARKER, 0)
        upgrade.encrypt_existing(s)
        assert len(looks) >= 2
    else:
        monkeypatch.setattr(Store, "create_user", create_user)
        s = Store(url, keys=K1)
    assert sorted(u["id"] for t in ("default", "acme") for u in s.list_users(t)) == [p["id"] for p in people]
    assert not inspect(s.engine).has_table("users")
    assert (s.get_user("usr-1")["password_hash"] == "changed-since") is (moment == "just finished")
    s.close()


def test_an_old_database_is_encrypted_when_opened(tmp_path):
    url, people = old_database(tmp_path)
    assert b"ophelia.kent" in everything_on_disk(tmp_path)
    for _ in range(2):                                                         # the second start finds nothing to do
        s = Store(url, keys=K1)
        for p in people:
            u = s.get_user(p["id"])
            assert {k: u[k] for k in ("username", "email", "password_hash", "tenant_id", "mfa_secret", "mfa_enabled", "disabled", "failed_attempts")} == \
                {k: p[k] for k in ("username", "email", "password_hash", "tenant_id", "mfa_secret", "mfa_enabled", "disabled", "failed_attempts")}
            assert u["roles"] == json.loads(p["roles"]) and verify_password(GOOD, u["password_hash"])
            assert s.find_user(p["tenant_id"], p["username"])["id"] == p["id"]  # also the two that differ only in case
        assert s.list_verdicts("default")[0]["analyst"] == "ophelia.kent" and s.active_suppressions("default")[0]["created_by"] == "lucinda"
        from sqlalchemy import inspect
        assert not inspect(s.engine).has_table("users")
        s.close()
        disk = everything_on_disk(tmp_path)
        for p in people:
            assert p["username"].encode() not in disk and p["email"].encode() not in disk
            assert p["password_hash"].encode() not in disk


def test_an_interrupted_upgrade_continues(tmp_path, monkeypatch):
    url, people = old_database(tmp_path)
    real, n = Store.create_user, []

    def dies(self, **kw):
        n.append(1)
        if len(n) == 4:
            raise RuntimeError("power cut")
        return real(self, **kw)
    monkeypatch.setattr(Store, "create_user", dies)
    with pytest.raises(RuntimeError):
        Store(url, keys=K1)
    monkeypatch.setattr(Store, "create_user", real)
    s = Store(url, keys=K1)
    assert sorted(u["id"] for t in ("default", "acme") for u in s.list_users(t)) == [p["id"] for p in people]
    s.close()


def test_a_bad_copy_keeps_the_old_table(tmp_path, monkeypatch):
    url, people = old_database(tmp_path)
    real = Store.create_user
    monkeypatch.setattr(Store, "create_user", lambda self, **kw: real(self, **{**kw, "roles": ["read_only"]}))
    with pytest.raises(CryptoError, match="old table was left unchanged"):
        Store(url, keys=K1)
    s = Store(url)
    with s.engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM users")).scalar() == len(people)
    s.close()


# =================================================================== signing up
@pytest.fixture
def fresh(tmp_path):
    """A new installation without any account, where people may ask for one."""
    ctx = build_ctx(tmp_path, security={"signup": "approval", "login_rate_per_minute": 10_000, "signup_rate_per_hour": 100_000, "require_mfa_roles": []})
    yield ctx, create_app(ctx)
    ctx.close()


@pytest.fixture
def running(fresh):
    ctx, app = fresh
    ctx.store.create_user(tenant_id="default", username="boss", email="boss@corp.example", password_hash=hash_password(PW), roles=["admin"])
    return ctx, app, session(app, "boss")


def form(username="newbie", email=None, password=GOOD, **kw):
    return {"username": username, "email": email or f"{username}@corp.example", "password": password, **kw}


def test_the_first_admin_needs_the_code_from_the_server(fresh):
    ctx, app = fresh
    c = TestClient(app)
    opts = c.get("/api/v1/auth/options").json()
    assert opts["setup_required"] is True and "code" not in json.dumps(opts).lower()
    code = ctx_code(ctx)
    assert re.fullmatch(r"([A-Z2-7]{5}-){3}[A-Z2-7]{5}", code) and ctx_code(ctx) == code
    for bad in (None, "", "AAAAA-AAAAA-AAAAA-AAAAA", code[:-1], code + "A", code.replace(code[0], "7" if code[0] != "7" else "A", 1)):
        r = c.post("/api/v1/auth/signup", json=form("root1", **({"setup_code": bad} if bad is not None else {})))
        assert r.status_code == 403, bad
    assert ctx.store.count_accounts() == 0
    assert c.post("/api/v1/auth/signup", json=form("root1", setup_code=code.lower().replace("-", " "))).status_code == 202
    assert session_as(app, "ROOT1", GOOD).get("/api/v1/auth/me").json()["roles"] == ["admin"]
    assert ctx_code(ctx) is None and c.get("/api/v1/auth/options").json()["setup_required"] is False
    r = c.post("/api/v1/auth/signup", json=form("root2", setup_code=code))          # used up: this is now a normal request
    assert r.status_code == 202 and [u["username"] for u in ctx.store.list_users("default")] == ["root1"]


@pytest.mark.parametrize("attempt", range(6))
def test_only_one_first_admin_even_at_the_same_moment(fresh, attempt):
    ctx, app = fresh
    code, got = ctx_code(ctx), []

    def go(i):
        got.append(TestClient(app).post("/api/v1/auth/signup", json=form(f"admin{i}", setup_code=code)).status_code)
    ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    admins = [u for u in ctx.store.list_users("default") if "admin" in u["roles"]]
    assert len(got) == 8 and len(admins) == 1


def test_signup_waits_for_an_administrator(running):
    ctx, app, boss = running
    c = TestClient(app)
    assert c.post("/api/v1/auth/signup", json=form()).status_code == 202
    good = c.post("/api/v1/auth/login", json={"username": "newbie", "password": GOOD})
    bad = c.post("/api/v1/auth/login", json={"username": "newbie", "password": GOOD + "x"})
    nobody = c.post("/api/v1/auth/login", json={"username": "ghost", "password": GOOD})
    assert good.status_code == 403 and "approve" in good.text and not good.cookies
    assert (bad.status_code, bad.text) == (nobody.status_code, nobody.text) == (401, nobody.text)
    assert "newbie" not in [u["username"] for u in boss.get("/api/v1/users").json()]
    req, = boss.get("/api/v1/signups").json()
    assert set(req) == {"id", "username", "email", "created_at"} and req["email"] == "newbie@corp.example"
    url = f"/api/v1/signups/{req['id']}/approve"
    for roles, code in ((["platform_admin"], 403), (["god"], 400), ([], 422), (["ingest"], 400)):
        assert boss.post(url, json={"roles": roles}).status_code in (code, 400), roles
    assert boss.post(url, json={"roles": ["analyst"]}).status_code == 200
    assert boss.post(url, json={"roles": ["admin"]}).status_code == 404            # decided once
    assert session_as(app, "newbie", GOOD).get("/api/v1/auth/me").json()["roles"] == ["analyst"]
    acts = [a["action"] for a in ctx.store.audit_rows("default", None, None, 1000)]
    assert {"account.requested", "account.approved"} <= set(acts)


def test_an_ordinary_admin_cannot_change_a_platform_admin(running):
    ctx, _, boss = running
    ops = ctx.store.create_user(tenant_id="default", username="ops", password_hash=hash_password(PW), roles=["platform_admin"])
    ana = ctx.store.create_user(tenant_id="default", username="ana2", password_hash=hash_password(PW), roles=["analyst"])
    for change in ({"disabled": True}, {"roles": ["read_only"]}, {"roles": ["analyst"], "disabled": False}):
        assert boss.patch(f"/api/v1/users/{ops['id']}", json=change).status_code == 403, change
        assert boss.patch(f"/api/v1/users/{ana['id']}", json=change).status_code == 200, change
    now = ctx.store.get_user(ops["id"])
    assert now["roles"] == ["platform_admin"] and not now["disabled"]


def test_rejected_requests_are_deleted(running):
    ctx, app, boss = running
    TestClient(app).post("/api/v1/auth/signup", json=form())
    rid = boss.get("/api/v1/signups").json()[0]["id"]
    assert boss.delete(f"/api/v1/signups/{rid}").status_code == 200 and boss.delete(f"/api/v1/signups/{rid}").status_code == 404
    assert ctx.store.get_user(rid) is None and boss.get("/api/v1/signups").json() == []
    boss_id = ctx.store.find_user("default", "boss")["id"]
    assert boss.delete(f"/api/v1/signups/{boss_id}").status_code == 404            # cannot be used to delete real accounts
    assert ctx.store.get_user(boss_id)


def test_the_form_does_not_reveal_who_has_an_account(running):
    ctx, app, _ = running
    c = TestClient(app)
    answers = [c.post("/api/v1/auth/signup", json=b) for b in (
        form("fresh1"), form("boss", "x1@corp.example"), form("BOSS", "x2@corp.example"), form("fresh2", "boss@corp.example"),
        form("fresh3", tenant="no-such-org"), form("fresh4", tenant="_platform"), form("fresh1", "x3@corp.example"))]
    assert {(r.status_code, r.text) for r in answers} == {(202, answers[0].text)}
    assert sorted(u["username"] for u in ctx.store.list_users("default", "pending")) == ["fresh1"]
    assert verify_password(PW, ctx.store.find_user("default", "boss")["password_hash"]), "an existing account is untouched"


def test_signing_in_does_not_reveal_who_has_an_account(running):
    """Unknown, wrong, disabled, waiting and locked accounts all answer alike to someone without the password."""
    ctx, app, _ = running
    TestClient(app).post("/api/v1/auth/signup", json=form("waiting"))
    ctx.store.create_user(tenant_id="default", username="gone", password_hash=hash_password(PW), roles=["analyst"], disabled=True)
    c, seen = TestClient(app), set()
    for name in ("boss", "ghost", "gone", "waiting"):
        for _ in range(ctx.settings.security.login_max_attempts + 3):
            r = c.post("/api/v1/auth/login", json={"username": name, "password": "not-the-password"})
            seen.add((r.status_code, r.text, tuple(sorted(k for k in r.headers if k != "date"))))
    assert len(seen) == 1 and next(iter(seen))[0] == 401
    r = c.post("/api/v1/auth/login", json={"username": "boss", "password": PW})
    assert r.status_code == 401 and not r.cookies, "a locked account stays locked, even with the right password"
    assert c.post("/api/v1/auth/login", json={"username": "gone", "password": PW}).status_code == 401
    assert [a for a in ctx.store.audit_rows("default", None, None, 1000) if a["action"] == "auth.locked"]


BAD_FORMS = [form("a"), form("x" * 65), form("bad name"), form("<script>"), form("a\nb"), form("system"), form("Orchestrator"), form("-dash"), form("\u202eevil"),
             form("\u0430lice"), form(email="nope"), form(email="a@b"), form(email="a b@c.de"), form(email="a@b..de"), form(email="a@b.de\nBcc: x@y.z"),
             form(email="<a@b.de>"), form(password="short"), form(password="password1234567"), form("newbie", password="Newbie-newbie-12345"),
             form(password="aaaaaaaaaaaaaaaa"), form(email="violet-harbour@corp.example"), {"username": "newbie"}, {}, form(password=""), form(password="x" * 5000)]


@pytest.mark.parametrize("n", range(len(BAD_FORMS)))
def test_bad_forms_are_refused_and_nothing_is_stored(running, n):
    ctx, app, _ = running
    r = TestClient(app).post("/api/v1/auth/signup", json=BAD_FORMS[n])
    assert r.status_code in (400, 422), r.text
    assert ctx.store.count_accounts("default", "pending") == 0
    assert GOOD not in r.text, "a password is never echoed"


@pytest.mark.parametrize("extra", [{"roles": ["admin"]}, {"status": "active"}, {"id": "usr-x"}, {"mfa_enabled": True}, {"is_admin": 1}])
def test_a_signup_cannot_set_other_fields(running, extra):
    ctx, app, _ = running
    assert TestClient(app).post("/api/v1/auth/signup", json=form(**extra)).status_code == 422
    assert ctx.store.count_accounts("default", "pending") == 0


def test_signup_limits(tmp_path):
    ctx = build_ctx(tmp_path, security={"signup": "approval", "signup_rate_per_hour": 5, "max_pending_signups": 3})
    ctx.store.create_user(tenant_id="default", username="boss", password_hash=hash_password(PW), roles=["admin"])
    c = TestClient(create_app(ctx))
    codes = [c.post("/api/v1/auth/signup", json=form(f"user{i}")).status_code for i in range(8)]
    assert codes == [202] * 5 + [429] * 3 and ctx.store.count_accounts("default", "pending") == 3
    from ala.accounts import Accounts
    with ctx.store.engine.begin() as k:
        k.execute(text("UPDATE accounts SET created_at='2026-01-01T00:00:00Z' WHERE status='pending'"))
    assert Accounts(ctx).pending("default") == [] and ctx.store.count_accounts("default", "pending") == 0      # old requests expire
    ctx.close()


def test_signup_is_off_unless_somebody_switches_it_on(tmp_path):
    ctx = build_ctx(tmp_path)
    c = TestClient(create_app(ctx))
    assert c.get("/api/v1/auth/options").json()["signup"] == "off"
    assert c.post("/api/v1/auth/signup", json=form("root1", setup_code=ctx_code(ctx))).status_code == 202   # the first admin still can
    for body in (form(), form("root2", setup_code="AAAAA-AAAAA-AAAAA-AAAAA"), form(tenant="acme")):
        assert c.post("/api/v1/auth/signup", json=body).status_code == 403
    assert ctx.store.count_accounts(status="pending") == 0 and ctx.store.count_accounts() == 1
    ctx.close()


def test_signups_belong_to_one_organisation(running):
    ctx, app, boss = running
    ctx.store.create_tenant("acme", "Acme")
    ctx.store.create_user(tenant_id="acme", username="chief", password_hash=hash_password(PW), roles=["admin"])
    chief = session(app, "chief", tenant="acme")
    TestClient(app).post("/api/v1/auth/signup", json=form(tenant="acme"))
    rid = chief.get("/api/v1/signups").json()[0]["id"]
    assert boss.get("/api/v1/signups").json() == []
    assert boss.post(f"/api/v1/signups/{rid}/approve", json={"roles": ["admin"]}).status_code == 404 == boss.delete(f"/api/v1/signups/{rid}").status_code
    assert chief.post(f"/api/v1/signups/{rid}/approve", json={"roles": ["analyst"]}).status_code == 200


def test_usernames_ignore_case_and_stay_unique(running):
    ctx, app, boss = running
    from sqlalchemy.exc import IntegrityError
    for name in ("Boss", "BOSS", " boss"):
        with pytest.raises(IntegrityError):
            ctx.store.create_user(tenant_id="default", username=name, password_hash="x", roles=[])
    assert session_as(app, "bOsS", PW).get("/api/v1/auth/me").json()["user"] == "boss"      # always the stored spelling


@pytest.mark.parametrize("seed", range(60))
def test_form_check_never_lets_odd_names_through(seed):
    rng = random.Random(f"form:{seed}")
    pool = "abcXYZ019._-@ <>\"'\\/\n\t\x00\u00e9\u0430\u200b\u202e$;|"
    for _ in range(30):
        name = "".join(rng.choice(pool) for _ in range(rng.randint(0, 12)))
        try:
            check_form(name, "someone@corp.example", GOOD, 12)
        except SignupError:
            continue
        assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{1,63}", name), repr(name)


@pytest.mark.parametrize("pw,weak", [
    ("password1234567", True), ("P@ssw0rd!2026", True), ("Welcome2026!!!", True), ("qwertyuiop1234", True), ("Summer2026Summer", True),
    ("Admin-Admin-2025", True), ("abcdefghijklmn", True), ("1qaz2wsx3edc4rfv", True), ("LetMeIn!!12345", True), ("abababababab", True), ("zaq1xsw2cde3", True),
    ("Correct-Horse-Battery-9", False), ("violet harbour lantern", False), ("k3#vQ9z!Lm2p", False), ("ichmaggrünetee", False), ("Password-of-my-Giraffe", False),
    ("\u6211\u559c\u6b22\u5728\u6e56\u8fb9\u6563\u6b65\u548c\u8bfb\u4e66\u559d\u8336", False)])
def test_guessable_passwords_are_refused(pw, weak):
    from ala.security.passwords import policy_problems
    assert bool(policy_problems(pw, min_length=12)) is weak, policy_problems(pw, min_length=12)


@pytest.mark.parametrize("bad", ["((((" * 1000, "ab" * 2000, "0" * 5000, "password" * 600])
def test_the_password_check_is_quick(bad):
    import time

    from ala.security.passwords import policy_problems
    t = time.perf_counter()
    policy_problems(bad[:4000])
    policy_problems(bad[:128])
    assert time.perf_counter() - t < 0.5


def test_the_sign_in_page_is_safe_for_password_managers_and_scripts(running):
    ctx, app, _ = running
    r = TestClient(app).get("/")
    page = r.text
    assert 'autocomplete="current-password"' in page and 'autocomplete="new-password"' in page and 'autocomplete="username"' in page
    assert "<script>" not in page and " onclick=" not in page and "unsafe-inline" not in r.headers["content-security-policy"].split("script-src")[1].split(";")[0]
    assert 'type="password"' in page and "method=\"get\"" not in page.lower()
