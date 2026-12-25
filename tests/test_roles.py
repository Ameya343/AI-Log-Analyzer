"""Who may do what: only administrators create users and roles, there are never more than two of them, and every
role stays inside its privileges and rules.

``EXPECTED`` is written by hand. It is the promise the documentation makes about the built-in roles, so a change in
``ala.security.rbac`` that widens a role has to be made here too.
"""
from __future__ import annotations

import itertools
import random
import threading
from datetime import timedelta

import pytest
from conftest import build_ctx
from fastapi.testclient import TestClient
from sqlalchemy import insert, select, text
from sqlalchemy.exc import IntegrityError
from test_gen_api_matrix import ROUTES, _call

from ala import changes
from ala.accounts import Accounts
from ala.api import auth
from ala.api.app import create_app
from ala.schema.models import Detection, Incident
from ala.security import passwords, rbac, totp
from ala.store import Store
from ala.store.db import AdminLimitError, accounts, admin_seats, custom_roles
from ala.util.timeutil import to_iso, utcnow

PW = "Correct-Horse-Battery-9"
OWN = "My-Very-Own-Passphrase-31"
SEV = ("low", "medium", "high", "critical")

_VIEW = "alerts:read incidents:read graph:read rules:read attack:read health:read assistant:use "
_L1 = _VIEW + "alerts:triage incidents:triage llm:use changes:read "
_L2 = _L1 + "events:read_raw suppressions:write models:read "
_AUD = ("alerts:read incidents:read rules:read models:read users:read compliance:read audit:read reports:attest health:read "
        "attack:read assistant:use changes:read")
# role: (privileges, highest severity it may clear, longest suppression in days, sees pseudonyms, two-factor sign-in)
EXPECTED = {
    "admin": (_L2 + "rules:write incidents:breach connectors:read connectors:write siem:deploy settings:write metrics:read ingest:write "
              "models:approve attack:update compliance:read audit:read reports:attest users:read users:write roles:write",
              "critical", 365, False, True),
    "incident_responder": (_L2 + "incidents:breach compliance:read", "critical", 14, False, True),
    "soc_l1": (_L1, "medium", 0, False, False),
    "soc_l2": (_L2, "high", 7, False, False),
    "soc_l3": (_L2 + "rules:write incidents:breach connectors:read siem:deploy", "critical", 30, False, True),
    "threat_hunter": (_VIEW + "events:read_raw llm:use models:read changes:read", "low", 0, False, False),
    "detection_engineer": (_VIEW + "events:read_raw llm:use rules:write models:read models:approve suppressions:write "
                           "connectors:read siem:deploy changes:read", "low", 30, False, True),
    "soc_manager": (_L1 + "incidents:breach models:read connectors:read compliance:read audit:read reports:attest users:read",
                    "critical", 0, False, True),
    "analyst": (_L2 + "incidents:breach", "critical", 30, False, False),
    "auditor": (_AUD, "low", 0, True, False),
    "read_only": (_VIEW, "low", 0, True, False),
    "platform_admin": ("alerts:read incidents:read rules:read models:read connectors:read users:read users:write roles:write "
                       "compliance:read audit:read tenants:read tenants:write health:read metrics:read attack:read "
                       "attack:update assistant:use changes:read", "low", 0, False, True),
    "ingest": ("ingest:write", "low", 0, False, False),
    "monitoring": ("metrics:read health:read", "low", 0, False, False),
}
PEOPLE = [r for r in EXPECTED if r not in ("ingest", "monitoring")]
CUSTOMISABLE = sorted(set(rbac.PRIVILEGES) - rbac.ADMIN_ONLY)


def ok(r, code=200):
    assert r.status_code == code, (r.request.method, str(r.request.url), r.status_code, r.text[:400])
    return r.json()


def login(app, username, password=PW, tenant=None, **kw):
    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"username": username, "password": password, **({"tenant": tenant} if tenant else {}), **kw})
    if r.status_code == 200:
        c.headers["x-ala-csrf"] = r.json()["csrf"]
    return c, r


def add(ctx, username, *roles, tenant="default", **kw):
    return ctx.store.create_user(tenant_id=tenant, username=username, password_hash=passwords.hash_password(PW),
                                 roles=list(roles), **kw)


def signed_in(ctx, app, username, *roles, tenant="default"):
    add(ctx, username, *roles, tenant=tenant)
    c, r = login(app, username, tenant=tenant)
    ok(r)
    return c


def role(label="Night shift", permissions=("incidents:read",), **rules):
    return {"label": label, "description": "made in a test", "permissions": list(permissions), "rules": rules}


@pytest.fixture
def org(tmp_path):
    """One organisation with one administrator. Two-factor sign-in is off, except where a test switches it on."""
    ctx = build_ctx(tmp_path, security={"login_rate_per_minute": 100_000, "api_rate_per_minute": 1_000_000, "require_mfa_roles": []})
    app = create_app(ctx)
    yield ctx, app, signed_in(ctx, app, "boss", "admin")
    ctx.close()


@pytest.fixture(scope="module")
def desk(tmp_path_factory):
    """Shared by the tests that work through many roles: one session per role, and incidents made on request."""
    ctx = build_ctx(tmp_path_factory.mktemp("roles"), security={
        "login_rate_per_minute": 100_000, "api_rate_per_minute": 1_000_000, "require_mfa_roles": [], "max_custom_roles": 500})
    app = create_app(ctx)
    ctx.store.create_tenant("ops", "Platform")
    who = {r: signed_in(ctx, app, f"u-{r}", r) for r in PEOPLE if r != "platform_admin"}
    yield ctx, app, who
    ctx.close()


_n = itertools.count(1)


def incident(ctx, severity, *alerts, tenant="default", **kw):
    """An open incident of this severity with one alert per severity named in ``alerts`` (default: the same)."""
    now, n = to_iso(utcnow()), next(_n)
    ids = []
    for i, sev in enumerate(alerts or (severity,)):
        d = Detection(id=f"det-{n:06d}-{i}", tenant=tenant, created_at=now, updated_at=now, first_seen=now, last_seen=now,
                      entity_type="host", entity_value=f"srv-{n}", family="test", score=50, severity=sev, title=f"alert {n}",
                      incident_id=f"inc-{n:06d}")
        ctx.engine.correlator._sign(d)
        ctx.store.upsert_detection(d)
        ids.append(d.id)
    inc = Incident(id=f"inc-{n:06d}", tenant=tenant, created_at=now, updated_at=now, first_seen=now, last_seen=now, score=50,
                   severity=severity, title=f"incident {n}", detection_ids=ids, entities={"host": [f"srv-{n}"]},
                   techniques=["T1110"], **kw)
    ctx.engine.correlator._sign(inc)
    ctx.store.upsert_incident(inc)
    return inc


# ============================================================================ built-in roles
def test_the_table_covers_every_built_in_role():
    assert set(EXPECTED) == set(rbac.ROLE_DEFS)
    assert rbac.ADMIN_ONLY == {"users:write", "roles:write", "tenants:read", "tenants:write"} and rbac.ADMIN_SEATS == 2


@pytest.mark.parametrize("perm", list(rbac.PRIVILEGES))
@pytest.mark.parametrize("name", list(EXPECTED))
def test_built_in_privileges_are_the_documented_ones(name, perm):
    assert (perm in rbac.ROLE_DEFS[name].permissions) == (perm in EXPECTED[name][0].split())


@pytest.mark.parametrize("name", list(EXPECTED))
def test_built_in_rules_are_the_documented_ones(ctx, name):
    a = rbac.access_for(ctx, "default", [name])            # a server with the standard settings
    assert (a.rules.max_severity, a.rules.max_suppress_days, a.rules.mask_identities, a.rules.require_mfa) == EXPECTED[name][1:]


def test_only_administrators_hold_the_administrator_privileges():
    for p in rbac.ADMIN_ONLY:
        assert rbac.PERMISSIONS[p] <= rbac.ADMIN_ROLES
    assert rbac.PERMISSIONS["users:write"] == rbac.PERMISSIONS["roles:write"] == {"admin", "platform_admin"}


def test_every_privilege_a_role_needs_first_is_there():
    for r in rbac.ROLE_DEFS.values():
        for p in r.permissions:
            assert rbac.IMPLIES.get(p, p) in r.permissions, (r.name, p)


def test_unknown_roles_give_nothing(ctx):
    a = rbac.access_for(ctx, "default", ["superuser", "custom_ghost", "custom_../../x", ""])
    assert a == rbac.Access() and not a.permissions and not a.can("incidents:read")


@pytest.mark.parametrize("seed", range(60))
def test_several_roles_together(ctx, seed):
    """More roles add privileges and never take a protection away, except that names are shown if one role shows them."""
    rnd = random.Random(seed)
    names = rnd.sample(list(EXPECTED), rnd.randint(2, 4))
    both, single = rbac.access_for(ctx, "default", names), [rbac.access_for(ctx, "default", [n]) for n in names]
    assert both.permissions == frozenset().union(*(a.permissions for a in single))
    assert both.rules.max_severity == max((a.rules.max_severity for a in single), key=SEV.index)
    assert both.rules.max_suppress_days == max(a.rules.max_suppress_days for a in single)
    assert both.rules.require_mfa == any(a.rules.require_mfa for a in single)
    assert both.rules.mask_identities == all(a.rules.mask_identities for a in single)
    assert rbac.access_for(ctx, "default", list(reversed(names))) == both


@pytest.mark.parametrize("seed", range(80))
def test_rules_of_several_custom_roles_together(seed):
    """Every mix of rules, which the built-in roles alone do not reach. One role that demands two-factor sign-in is
    enough, the shortest idle time counts, and a limit counts only if its role has the privilege it is about."""
    rnd = random.Random(f"together:{seed}")
    roles = []
    for i in range(rnd.randint(1, 4)):
        perms = {"incidents:read"} | {p for p in ("incidents:triage", "alerts:triage", "suppressions:write") if rnd.random() < 0.4}
        roles.append(rbac.Role(f"custom_{i}", f"R{i}", "", frozenset(perms), rbac.Rules(
            max_severity=rnd.choice(SEV), max_suppress_days=rnd.choice([0, 7, 30, 365]), mask_identities=rnd.random() < 0.5,
            require_mfa=rnd.random() < 0.3, idle_minutes=rnd.choice([None, 5, 15, 60])), builtin=False))
    got = rbac.combine(roles).rules
    severity, days, idle, hide, two_factor = 0, 0, 10**6, True, False
    for r in roles:
        if "incidents:triage" in r.permissions or "alerts:triage" in r.permissions:
            severity = max(severity, SEV.index(r.rules.max_severity))
        if "suppressions:write" in r.permissions:
            days = max(days, r.rules.max_suppress_days)
        idle = min(idle, r.rules.idle_minutes or 10**6)
        hide = hide and r.rules.mask_identities
        two_factor = two_factor or r.rules.require_mfa
    assert SEV.index(got.max_severity) == max(severity, SEV.index("low")) and got.max_suppress_days == days
    assert (got.idle_minutes or 10**6, got.mask_identities, got.require_mfa) == (idle, hide, two_factor)


# ============================================================================ at most two administrators
def admins(ctx, tenant="default"):
    return sorted(u["username"] for u in ctx.store.list_users(tenant) if rbac.is_admin(u["roles"]) and not u["disabled"])


def seats(ctx, tenant="default"):
    with ctx.store.engine.connect() as c:
        ids = c.execute(select(admin_seats.c.user_id).where(admin_seats.c.tenant_id == tenant)).scalars().all()
    return sorted(ctx.store.get_user(i)["username"] for i in ids)


def new_user(username, *roles, **kw):
    return {"username": username, "roles": list(roles), **kw}


def test_a_third_administrator_is_refused_on_every_path(org):
    ctx, app, boss = org
    ctx.settings.security.signup = "approval"
    second = ok(boss.post("/api/v1/users", json=new_user("second", "admin")), 201)
    r = boss.post("/api/v1/users", json=new_user("third", "admin"))
    assert r.status_code == 409 and "2 administrators" in r.json()["detail"]
    assert ctx.store.find_user("default", "third") is None                          # nothing half-made stays behind
    ana = ok(boss.post("/api/v1/users", json=new_user("ana", "soc_l1")), 201)
    for roles in (["admin"], ["admin", "soc_l1"]):
        assert boss.patch(f"/api/v1/users/{ana['id']}", json={"roles": roles}).status_code == 409
    assert ctx.store.get_user(ana["id"])["roles"] == ["soc_l1"]
    TestClient(app).post("/api/v1/auth/signup", json={"username": "asker", "email": "a@corp.example", "password": OWN})
    rid = ok(boss.get("/api/v1/signups"))[0]["id"]
    assert boss.post(f"/api/v1/signups/{rid}/approve", json={"roles": ["admin"]}).status_code == 409
    assert ctx.store.get_user(rid)["status"] == "pending"                           # and it can still be decided
    ok(boss.post(f"/api/v1/signups/{rid}/approve", json={"roles": ["read_only"]}))
    # a disabled administrator frees the seat, somebody else takes it, and switching the first one on again is refused
    ok(boss.patch(f"/api/v1/users/{second['id']}", json={"disabled": True}))
    ok(boss.patch(f"/api/v1/users/{ana['id']}", json={"roles": ["admin"]}))
    r = boss.patch(f"/api/v1/users/{second['id']}", json={"disabled": False})
    assert r.status_code == 409 and ctx.store.get_user(second["id"])["disabled"]
    assert admins(ctx) == seats(ctx) == ["ana", "boss"]


def test_the_last_administrator_stays(org):
    ctx, _, boss = org
    me = ctx.store.find_user("default", "boss")["id"]
    for change in ({"roles": ["soc_l1"]}, {"disabled": True}, {"roles": ["read_only"], "disabled": True}):
        r = boss.patch(f"/api/v1/users/{me}", json=change)
        assert r.status_code == 409 and "last administrator" in r.json()["detail"]
    ok(boss.get("/api/v1/users"))
    ok(boss.post("/api/v1/users", json=new_user("second", "admin")), 201)
    ok(boss.patch(f"/api/v1/users/{me}", json={"roles": ["soc_l1"]}))              # now somebody can take over
    assert admins(ctx) == seats(ctx) == ["second"]
    assert boss.get("/api/v1/users").status_code == 403                              # from the very next request


def test_each_organisation_has_its_own_two(org):
    ctx, app, _ = org
    ctx.store.create_tenant("acme", "Acme")
    for t in ("default", "acme"):
        for i in range(4):
            try:
                add(ctx, f"{t}-{i}", "admin", tenant=t)
            except AdminLimitError:
                pass
    assert len(admins(ctx)) == len(admins(ctx, "acme")) == 2


@pytest.mark.parametrize("seat", [0, 3, 99, -1])
def test_the_database_itself_refuses_a_third_seat(org, seat):
    ctx = org[0]
    with pytest.raises(IntegrityError), ctx.store.engine.begin() as c:
        c.execute(insert(admin_seats).values(tenant_id="default", seat=seat, user_id="usr-x"))


def race(*jobs):
    """Runs the jobs at the same moment; returns what each raised or returned."""
    out, gate = [None] * len(jobs), threading.Barrier(len(jobs))

    def go(i):
        gate.wait()
        try:
            out[i] = jobs[i]()
        except Exception as exc:  # noqa: BLE001
            out[i] = exc
    ts = [threading.Thread(target=go, args=(i,)) for i in range(len(jobs))]
    [t.start() for t in ts]
    [t.join() for t in ts]
    return out


@pytest.mark.parametrize("attempt", range(8))
def test_many_new_administrators_at_the_same_moment(org, attempt):
    ctx, _, _ = org
    got = race(*(lambda i=i: add(ctx, f"root{i}", "admin") for i in range(8)))
    assert sum(isinstance(x, dict) for x in got) == 1 and sum(isinstance(x, AdminLimitError) for x in got) == 7
    assert len(admins(ctx)) == 2 and admins(ctx) == seats(ctx)


@pytest.mark.parametrize("attempt", range(8))
def test_two_administrators_removing_each_other_leave_one(org, attempt):
    ctx, _, _ = org
    a, b = ctx.store.find_user("default", "boss")["id"], add(ctx, "second", "admin")["id"]
    kw = [{"disabled": True}, {"roles": ["soc_l1"]}]
    got = race(lambda: ctx.store.change_access("default", b, **kw[attempt % 2]),
               lambda: ctx.store.change_access("default", a, **kw[attempt // 2 % 2]))
    assert sum(isinstance(x, AdminLimitError) for x in got) == 1 and got.count(True) == 1
    assert len(admins(ctx)) == 1 and admins(ctx) == seats(ctx)


@pytest.mark.parametrize("seed", range(12))
def test_random_changes_never_break_the_limit(org, seed):
    ctx, _, _ = org
    rnd = random.Random(seed)
    ids = [ctx.store.find_user("default", "boss")["id"]] + [add(ctx, f"p{i}", "soc_l1")["id"] for i in range(5)]
    for _ in range(60):
        kw = rnd.choice([{"roles": ["admin"]}, {"roles": ["soc_l2"]}, {"disabled": True}, {"disabled": False},
                         {"roles": ["admin", "soc_l3"], "disabled": False}])
        try:
            assert ctx.store.change_access("default", rnd.choice(ids), **kw)
        except AdminLimitError:
            pass
        assert 1 <= len(admins(ctx)) <= 2 and admins(ctx) == seats(ctx)


def test_the_general_update_cannot_be_used_to_go_around_it(org):
    ctx, _, _ = org
    uid = add(ctx, "ana", "soc_l1")["id"]
    for kw in ({"roles": ["admin"]}, {"disabled": False}, {"status": "active"}):
        with pytest.raises(ValueError):
            ctx.store.update_user(uid, **kw)


def older_database(tmp_path, admins_=4):
    """A database from before the limit: four administrators, no seats, no roles table, no temporary passwords."""
    ctx = build_ctx(tmp_path, security={"require_mfa_roles": [], "login_rate_per_minute": 100_000})
    for i in range(admins_):
        add(ctx, f"old{i}", "admin", over_limit=True, created_at=f"2026-0{i + 1}-01T00:00:00Z")
    add(ctx, "ana", "analyst")
    with ctx.store.engine.begin() as c:
        c.execute(text("DROP TABLE admin_seats"))
        c.execute(text("DROP TABLE custom_roles"))
        c.execute(text("ALTER TABLE accounts DROP COLUMN temp_password_until"))
    ctx.close()


def test_an_older_database_with_more_administrators_keeps_working(tmp_path):
    older_database(tmp_path)
    ctx = build_ctx(tmp_path, security={"require_mfa_roles": [], "login_rate_per_minute": 100_000})
    app = create_app(ctx)
    assert seats(ctx) == ["old0", "old1"] and len(admins(ctx)) == 4
    c, r = login(app, "old3")
    ok(r)
    assert c.post("/api/v1/users", json=new_user("new", "admin")).status_code == 409
    ids = {u["username"]: u["id"] for u in ok(c.get("/api/v1/users"))}
    ok(c.patch(f"/api/v1/users/{ids['old0']}", json={"roles": ["soc_l3"]}))
    assert seats(ctx) == ["old1", "old2"]                                            # the next oldest moves up
    ok(c.patch(f"/api/v1/users/{ids['old1']}", json={"disabled": True}))
    assert seats(ctx) == ["old2", "old3"] and c.post("/api/v1/users", json=new_user("new", "admin")).status_code == 409
    ok(c.patch(f"/api/v1/users/{ids['old2']}", json={"roles": ["soc_l3"]}))
    ok(c.post("/api/v1/users", json=new_user("new", "admin")), 201)
    ctx.close()


@pytest.mark.parametrize("attempt", range(4))
def test_several_servers_open_an_older_database_at_once(tmp_path, attempt):
    older_database(tmp_path)
    got = race(*(lambda: build_ctx(tmp_path, security={"require_mfa_roles": []}) for _ in range(4)))
    assert not [x for x in got if isinstance(x, Exception)], got
    assert seats(got[0]) == ["old0", "old1"] and got[0].store.find_user("default", "ana")["temp_password_until"] is None
    [x.close() for x in got]


# ============================================================================ only administrators create users
def test_a_new_user_chooses_their_own_password_first(org):
    ctx, app, boss = org
    made = ok(boss.post("/api/v1/users", json=new_user("ana", "soc_l1", email="ana@corp.example")), 201)
    temp = made["temporary_password"]
    assert len(temp) >= 20 and not passwords.policy_problems(temp, username="ana")
    assert temp not in boss.get("/api/v1/users").text and temp not in str(ctx.store.audit_rows("default", None, None, 1000))
    c, r = login(app, "ana", temp)
    assert ok(r)["password_change_required"] is True
    me = ok(c.get("/api/v1/auth/me"))
    assert me["password_change_required"] and me["permissions"] == [] and me["role_labels"] == ["SOC Analyst L1"]
    for m, path, _ in ROUTES:
        r = _call(c, m, path)
        assert r.status_code == 403 and "own password" in r.json()["detail"], (m, path)
    assert c.post("/api/v1/auth/mfa/setup").status_code == 403
    for new, why in ((temp, "differs"), ("short", "at least"), ("ana-likes-long-Passphrases-7", "username")):
        r = c.post("/api/v1/auth/password", json={"current": temp, "new": new})
        assert r.status_code == 400 and why in r.json()["detail"]
    r = c.post("/api/v1/auth/password", json={"current": temp + "x", "new": OWN})
    assert r.status_code == 400 and "current password" in r.json()["detail"]
    c.headers["x-ala-csrf"] = ok(c.post("/api/v1/auth/password", json={"current": temp, "new": OWN}))["csrf"]
    assert ok(c.get("/api/v1/auth/me"))["password_change_required"] is False and ok(c.get("/api/v1/incidents")) == []
    assert login(app, "ana", temp)[1].status_code == 401 and login(app, "ana", OWN)[1].status_code == 200


def test_a_password_the_administrator_typed_is_temporary_too(org):
    _, app, boss = org
    ok(boss.post("/api/v1/users", json=new_user("bo", "soc_l2", password=OWN)), 201)
    c, r = login(app, "bo", OWN)
    assert ok(r)["password_change_required"] and c.get("/api/v1/incidents").status_code == 403


def test_a_temporary_password_expires(org):
    ctx, app, boss = org
    made = ok(boss.post("/api/v1/users", json=new_user("ana", "soc_l1")), 201)
    days = (auth.parse_time(made["valid_until"]) - utcnow()).total_seconds() / 86400
    assert 6.9 < days <= 7
    ctx.store.update_user(made["id"], temp_password_until=to_iso(utcnow() - timedelta(minutes=1)))
    c, r = login(app, "ana", made["temporary_password"])
    assert r.status_code == 403 and "expired" in r.json()["detail"] and not c.cookies
    wrong = login(app, "ana", "something-Else-774")[1]                               # a stranger learns nothing from it
    assert wrong.status_code == 401 and "expired" not in wrong.text


@pytest.mark.parametrize("body", [
    new_user("a b", "soc_l1"), new_user("-ana", "soc_l1"), new_user("system", "soc_l1"), new_user("ana<script>", "soc_l1"),
    new_user("ana", "god"), new_user("ana", "custom_nothing"), new_user("ana", "ingest"), new_user("ana", "monitoring"),
    new_user("ana", "soc_l1", "ingest"), new_user("ana", "soc_l1", email="nonsense"), new_user("ana", "soc_l1", password="short"),
    new_user("ana", "soc_l1", password="Password2026!"), new_user("ana"), new_user("ana", *["soc_l1"] * 6),
    new_user("ana", "x" * 65), {"username": "ana"}, {"roles": ["soc_l1"]}, new_user("ana", "platform_admin")])
def test_bad_new_users_are_refused(org, body):
    ctx, _, boss = org
    r = boss.post("/api/v1/users", json=body)
    assert r.status_code in (400, 403, 422), r.text
    assert [u["username"] for u in ctx.store.list_users("default")] == ["boss"]


def test_names_and_addresses_are_used_once(org):
    ctx, _, boss = org
    ok(boss.post("/api/v1/users", json=new_user("ana", "soc_l1", email="ana@corp.example")), 201)
    assert boss.post("/api/v1/users", json=new_user("ANA", "soc_l1")).status_code == 409
    assert boss.post("/api/v1/users", json=new_user("other", "soc_l1", email="Ana@Corp.example")).status_code == 409
    assert len(ctx.store.list_users("default")) == 2


def test_resetting_somebody_who_is_locked_out(org):
    ctx, app, boss = org
    ana = add(ctx, "ana", "soc_l1")
    old, _ = login(app, "ana")
    ctx.store.update_user(ana["id"], mfa_enabled=True, mfa_secret=ctx.keys.encrypt("default", totp.new_secret()),
                          locked_until=to_iso(utcnow() + timedelta(hours=1)))
    assert [u["locked"] for u in ok(boss.get("/api/v1/users")) if u["username"] == "ana"] == [True]
    url = f"/api/v1/users/{ana['id']}/reset"
    assert boss.post(url, json={}).status_code == 400 and boss.post(url, json={"password": True, "roles": ["admin"]}).status_code == 422
    out = ok(boss.post(url, json={"two_factor": True}))
    assert "temporary_password" not in out and old.get("/api/v1/auth/me").status_code == 401
    ok(login(app, "ana")[1])
    out = ok(boss.post(url, json={"password": True}))
    assert login(app, "ana")[1].status_code == 401
    assert ok(login(app, "ana", out["temporary_password"])[1])["password_change_required"]
    resets = [a for a in ctx.store.audit_rows("default", None, None, 1000) if a["action"] == "user.reset"]
    assert len(resets) == 2 and out["temporary_password"] not in str(resets)


def test_nobody_resets_themselves_or_somebody_elsewhere(org):
    ctx, _, boss = org
    ctx.store.create_tenant("acme", "Acme")
    other = add(ctx, "chief", "admin", tenant="acme")["id"]
    ops = add(ctx, "ops", "platform_admin")["id"]
    for uid, code in ((ctx.store.find_user("default", "boss")["id"], 400), (other, 404), (ops, 403), ("usr-none", 404)):
        assert boss.post(f"/api/v1/users/{uid}/reset", json={"two_factor": True, "password": True}).status_code == code


@pytest.mark.parametrize("name", [r for r in PEOPLE if r not in rbac.ADMIN_ROLES])
def test_no_other_role_can_change_accounts_or_roles(desk, name):
    ctx, app, who = desk
    c, me = who[name], ctx.store.find_user("default", f"u-{name}")["id"]
    r1 = c.post("/api/v1/users", json=new_user(f"friend-{name}", "admin"))
    r2 = c.patch(f"/api/v1/users/{me}", json={"roles": ["admin"]})
    r3 = c.post("/api/v1/roles", json=role(f"Mine {name}", ["incidents:read"]))
    r4 = c.put("/api/v1/roles/custom_mine", json=role("Mine", ["incidents:read"]))
    r5 = c.post(f"/api/v1/users/{me}/reset", json={"two_factor": True})
    r6 = c.post("/api/v1/tokens", json={"name": "t", "roles": ["analyst"], "days": 1})
    r7 = c.delete("/api/v1/roles/custom_mine")
    r8 = c.get("/api/v1/incidents", headers={"x-ala-tenant": "ops"})
    assert {r.status_code for r in (r1, r2, r3, r4, r5, r6, r7, r8)} == {403}
    assert ctx.store.get_user(me)["roles"] == [name]


# ============================================================================ custom roles
def test_a_custom_role_from_start_to_end(org):
    ctx, app, boss = org
    made = ok(boss.post("/api/v1/roles", json=role("Night shift", ["incidents:triage", "llm:use"], max_severity="medium")), 201)
    assert made["name"] == "custom_night_shift" and not made["builtin"]
    assert set(made["permissions"]) == {"incidents:triage", "incidents:read", "llm:use", "assistant:use"}      # what they need comes along
    ana = add(ctx, "ana", "custom_night_shift")
    c, r = login(app, "ana")
    me = ok(c.get("/api/v1/auth/me"))
    assert me["role_labels"] == ["Night shift"] and set(me["permissions"]) == set(made["permissions"])
    ok(c.get("/api/v1/incidents"))
    assert c.get("/api/v1/detections").status_code == 403
    # a change counts from the next request of people who are signed in
    ok(boss.put("/api/v1/roles/custom_night_shift", json=role("Night shift", ["alerts:read"])))
    assert c.get("/api/v1/incidents").status_code == 403 and c.get("/api/v1/detections").status_code == 200
    assert next(x for x in ok(boss.get("/api/v1/roles"))["roles"] if x["name"] == "custom_night_shift")["in_use"] == 1
    r = boss.delete("/api/v1/roles/custom_night_shift")
    assert r.status_code == 409 and "another role" in r.json()["detail"]
    ok(boss.patch(f"/api/v1/users/{ana['id']}", json={"roles": ["read_only"]}))
    ok(boss.delete("/api/v1/roles/custom_night_shift"))
    assert boss.delete("/api/v1/roles/custom_night_shift").status_code == 404
    log = {a["action"]: a for a in ctx.store.audit_rows("default", None, None, 1000)}
    assert {"role.created", "role.changed", "role.deleted"} <= set(log)
    assert log["role.changed"]["details"]["before"]["permissions"] != log["role.changed"]["details"]["after"]["permissions"]
    assert ctx.audit.verify("default")["valid"]


@pytest.mark.parametrize("body,code", [
    (role("X1", ["users:write"]), 400), (role("X1", ["incidents:read", "roles:write"]), 400), (role("X1", ["tenants:read"]), 400),
    (role("X1", ["tenants:write"]), 400), (role("X1", ["*"]), 400), (role("X1", ["incidents:*"]), 400), (role("X1", ["admin"]), 400),
    (role("X1", []), 422), (role("Administrator"), 409), (role("administrator"), 409), (role("SOC-Analyst L1"), 409),
    (role("soc l1"), 409), (role("Platform_Admin"), 409), (role("x"), 422), (role("y" * 61), 422), (role("<b>Boss</b>"), 400),
    (role("\u202enimda"), 400), (role("a\nb"), 201), (role("  "), 400), (role("X1", max_severity="none"), 422),
    (role("X1", max_suppress_days=366), 422), (role("X1", max_suppress_days=-1), 422), (role("X1", idle_minutes=1), 422),
    (role("X1", is_admin=True), 422), ({**role("X1"), "name": "admin"}, 422), ({**role("X1"), "builtin": True}, 422),
    ({**role("X1"), "tenant_id": "acme"}, 422), (role("X1", ["events:read_raw"], mask_identities=True), 400),
    (role("X1", ["incidents:triage"], mask_identities=True), 400), (role("X1", ["llm:use"], mask_identities=True), 400),
    (role("X1", ["incidents:read", "graph:read"], mask_identities=True), 201), (role("Équipe de nuit (Paris)"), 201)])
def test_what_a_custom_role_may_be(org, body, code):
    ctx, _, boss = org
    r = boss.post("/api/v1/roles", json=body)
    assert r.status_code == code, r.text
    assert len(ctx.store.list_custom_roles("default")) == (code == 201)


def test_names_of_custom_roles_are_unique(org):
    ctx, _, boss = org
    ok(boss.post("/api/v1/roles", json=role("Night shift")), 201)
    for label in ("Night shift", "night SHIFT", "Night  shift", "Night-shift"):
        assert boss.post("/api/v1/roles", json=role(label)).status_code == 409, label
    ok(boss.post("/api/v1/roles", json=role("Day shift")), 201)
    assert boss.put("/api/v1/roles/custom_day_shift", json=role("Night shift")).status_code == 409
    ok(boss.put("/api/v1/roles/custom_day_shift", json=role("Day shift", ["alerts:read"])))
    got = race(*(lambda: boss.post("/api/v1/roles", json=role("Late")).status_code for _ in range(6)))
    assert sorted(got) == [201] + [409] * 5


def test_built_in_roles_cannot_be_changed(org):
    _, _, boss = org
    before = {k: (v.permissions, v.rules) for k, v in rbac.ROLE_DEFS.items()}
    for name in rbac.ROLE_DEFS:
        assert boss.put(f"/api/v1/roles/{name}", json=role("Other", ["incidents:read"])).status_code == 400
        assert boss.delete(f"/api/v1/roles/{name}").status_code == 400
    assert before == {k: (v.permissions, v.rules) for k, v in rbac.ROLE_DEFS.items()}


def test_there_is_a_limit_to_the_number_of_roles(org):
    ctx, _, boss = org
    ctx.settings.security.max_custom_roles = 3
    assert [boss.post("/api/v1/roles", json=role(f"Team {i}")).status_code for i in range(5)] == [201] * 3 + [409] * 2


def test_custom_roles_belong_to_one_organisation(org):
    ctx, app, boss = org
    ctx.store.create_tenant("acme", "Acme")
    chief = signed_in(ctx, app, "chief", "admin", tenant="acme")
    ok(chief.post("/api/v1/roles", json=role("Acme team", ["incidents:read"])), 201)
    assert "Acme team" not in boss.get("/api/v1/roles").text
    assert boss.put("/api/v1/roles/custom_acme_team", json=role("Mine")).status_code == 404
    assert boss.delete("/api/v1/roles/custom_acme_team").status_code == 404
    assert boss.post("/api/v1/users", json=new_user("spy", "custom_acme_team")).status_code == 400
    # the same name in two organisations is two different roles
    ok(boss.post("/api/v1/roles", json=role("Acme team", ["alerts:read"])), 201)
    assert rbac.access_for(ctx, "default", ["custom_acme_team"]).permissions == {"alerts:read"}
    assert rbac.access_for(ctx, "acme", ["custom_acme_team"]).permissions == {"incidents:read"}


def test_a_role_changed_in_the_database_still_cannot_administer(org):
    """Someone who can write to the database but does not have the master key."""
    ctx, app, boss = org
    ok(boss.post("/api/v1/roles", json=role("Night shift")), 201)
    with ctx.store.engine.begin() as c:
        c.execute(custom_roles.update().values(permissions=[*rbac.PRIVILEGES, "everything"], rules={
            "max_severity": "beyond", "max_suppress_days": 5, "unknown": 1}))
    a = rbac.access_for(ctx, "default", ["custom_night_shift"])
    assert a.permissions == frozenset(CUSTOMISABLE) and a.rules.max_severity == "low"
    with ctx.store.engine.begin() as c:
        c.execute(custom_roles.update().values(rules={"mask_identities": True}))
    assert rbac.access_for(ctx, "default", ["custom_night_shift"]).permissions == rbac.MASKABLE
    c = signed_in(ctx, app, "ana", "custom_night_shift")
    assert c.post("/api/v1/users", json=new_user("x", "admin")).status_code == 403


@pytest.mark.parametrize("perm", CUSTOMISABLE)
def test_a_role_with_one_privilege_opens_exactly_its_routes(desk, perm):
    ctx, app, who = desk
    made = ok(who["admin"].post("/api/v1/roles", json=role(f"Only {perm.replace(':', ' ')}", [perm])), 201)
    assert set(made["permissions"]) == {perm} | ({rbac.IMPLIES[perm]} if perm in rbac.IMPLIES else set())
    c = signed_in(ctx, app, f"only-{perm.replace(':', '-')}", made["name"])
    for m, path, (need,) in ROUTES:
        if path.endswith(("/stream", "/update-from-mitre")):                         # tested on their own
            continue
        r = _call(c, m, path)
        assert (r.status_code == 403) == (need not in made["permissions"]), (m, path, r.status_code, r.text[:200])
        assert r.status_code < 500


@pytest.mark.parametrize("seed", range(40))
def test_random_custom_roles(desk, seed):
    """What a role was made with is what it gives, whatever the combination, and never an administrator privilege."""
    ctx, app, who = desk
    rnd = random.Random(seed)
    masked = rnd.random() < 0.3
    pool = sorted(rbac.MASKABLE) if masked else CUSTOMISABLE
    want = rnd.sample(pool, rnd.randint(1, len(pool)))
    rules = {"max_severity": rnd.choice(SEV), "max_suppress_days": rnd.randint(0, 365), "mask_identities": masked,
             "idle_minutes": rnd.choice([None, 5, 30])}
    made = ok(who["admin"].post("/api/v1/roles", json=role(f"Random {seed}", want, **rules)), 201)
    a = rbac.access_for(ctx, "default", [made["name"]])
    assert a.permissions == set(want) | {rbac.IMPLIES[p] for p in want if p in rbac.IMPLIES} == set(made["permissions"])
    assert not a.permissions & rbac.ADMIN_ONLY and a.rules.mask_identities == masked and a.rules.idle_minutes == rules["idle_minutes"]
    assert a.rules.max_severity == (rules["max_severity"] if a.permissions & {"incidents:triage", "alerts:triage"} else "low")
    assert a.rules.max_suppress_days == (rules["max_suppress_days"] if "suppressions:write" in a.permissions else 0)


# ============================================================================ rules: severity
TRIAGE = [r for r in PEOPLE if "incidents:triage" in EXPECTED[r][0].split()]
STEPS = {
    "close": (True, "incidents/{i}/status", {"status": "closed"}),
    "close as attack": (True, "incidents/{i}/status", {"status": "closed", "verdict": "true_positive"}),
    "open but harmless": (True, "incidents/{i}/status", {"status": "open", "verdict": "false_positive"}),
    "false alarm": (True, "incidents/{i}/verdict", {"label": "false_positive"}),
    "harmless": (True, "incidents/{i}/verdict", {"label": "benign_true_positive"}),
    "alert false alarm": (True, "detections/{d}/verdict", {"label": "false_positive"}),
    "alert harmless": (True, "detections/{d}/verdict", {"label": "benign_true_positive"}),
    "attack": (False, "incidents/{i}/verdict", {"label": "true_positive"}),
    "alert attack": (False, "detections/{d}/verdict", {"label": "true_positive"}),
    "pass on": (False, "incidents/{i}/status", {"status": "open", "assignee": "u-soc_l3"}),
}


@pytest.mark.parametrize("severity", SEV)
@pytest.mark.parametrize("step", list(STEPS))
@pytest.mark.parametrize("name", TRIAGE)
def test_nobody_clears_more_than_their_role_allows(desk, name, step, severity):
    ctx, _, who = desk
    limited, path, body = STEPS[step]
    inc = incident(ctx, severity)
    r = who[name].post("/api/v1/" + path.format(i=inc.id, d=inc.detection_ids[0]), json=body)
    allowed = not limited or SEV.index(severity) <= SEV.index(EXPECTED[name][1])
    assert r.status_code == (200 if allowed else 403), r.text
    now, det = ctx.store.get_incident("default", inc.id), ctx.store.get_detection("default", inc.detection_ids[0])
    if not allowed:
        assert severity in r.json()["detail"] and "higher role" in r.json()["detail"]
        assert (now.status, now.verdict, det.verdict, det.status) == ("open", None, None, "open")
        assert not [c for c in ctx.store.list_changes("default", limit=5) if inc.id in str(c["params"])]


def test_an_incident_counts_as_severe_as_its_worst_open_alert(desk):
    ctx, _, who = desk
    inc = incident(ctx, "medium", "low", "critical")
    url = f"/api/v1/incidents/{inc.id}/verdict"
    assert who["soc_l1"].post(url, json={"label": "false_positive"}).status_code == 403
    ok(who["soc_l3"].post(f"/api/v1/detections/{inc.detection_ids[1]}/verdict", json={"label": "benign_true_positive"}))
    ok(who["soc_l1"].post(url, json={"label": "false_positive"}))                    # the critical one was decided by L3


@pytest.mark.parametrize("name", TRIAGE)
def test_undoing_a_change_has_the_same_limit(desk, name):
    ctx, _, who = desk
    inc = incident(ctx, "critical", status="closed", verdict="false_positive")
    change = ok(who["soc_l3"].post(f"/api/v1/incidents/{inc.id}/status", json={"status": "open", "verdict": "true_positive"}))["change_id"]
    r = who[name].post(f"/api/v1/changes/{change}/rollback", json={"acknowledged": True, "reason": "close it again"})
    allowed = EXPECTED[name][1] == "critical"
    assert r.status_code == (200 if allowed else 403), r.text
    assert ctx.store.get_incident("default", inc.id).status == ("closed" if allowed else "open")
    if not allowed:                                                                    # and it can still be undone by others
        ok(who["admin"].post(f"/api/v1/changes/{change}/rollback", json={"acknowledged": True, "reason": "agreed"}))


def test_l1_can_undo_its_own_work(desk):
    ctx, _, who = desk
    inc = incident(ctx, "medium")
    change = ok(who["soc_l1"].post(f"/api/v1/incidents/{inc.id}/status", json={"status": "closed", "verdict": "false_positive"}))["change_id"]
    ok(who["soc_l1"].post(f"/api/v1/changes/{change}/rollback", json={"acknowledged": True, "reason": "too fast"}))
    assert ctx.store.get_incident("default", inc.id).status == "open"


# ============================================================================ rules: suppression, assistant
SUPPRESS = [r for r in PEOPLE if r != "platform_admin"]


@pytest.mark.parametrize("delta", [0, 1])
@pytest.mark.parametrize("name", SUPPRESS)
def test_suppressions_last_as_long_as_the_role_allows(desk, name, delta):
    _, _, who = desk
    most = EXPECTED[name][2]
    r = who[name].post("/api/v1/suppressions", json={"entity_type": "host", "entity_value": "printer-1", "reason": "noisy", "days": max(1, min(365, most + delta))})
    if "suppressions:write" not in EXPECTED[name][0].split():
        assert r.status_code == 403
    else:
        assert r.status_code == (201 if delta == 0 or most == 365 else 403), r.text


def test_undoing_a_removed_suppression_has_the_same_limit(desk):
    _, _, who = desk
    row = ok(who["soc_l3"].post("/api/v1/suppressions", json={"rule_id": "r-1", "reason": "tuning", "days": 30}), 201)
    change = ok(who["soc_l2"].delete(f"/api/v1/suppressions/{row['id']}"))["change_id"]
    url, body = f"/api/v1/changes/{change}/rollback", {"acknowledged": True, "reason": "bring it back"}
    r = who["soc_l2"].post(url, json=body)
    assert r.status_code == 403 and "7 days" in r.json()["detail"]
    ok(who["soc_l3"].post(url, json=body))


@pytest.mark.parametrize("name,severity,offered", [("soc_l1", "medium", True), ("soc_l1", "high", False), ("soc_l2", "high", True),
                                                   ("soc_l2", "critical", False), ("soc_l3", "critical", True), ("threat_hunter", "low", False)])
def test_the_assistant_only_offers_what_the_role_can_do(desk, name, severity, offered):
    from ala.assistant import Reply
    ctx, _, who = desk
    inc = incident(ctx, severity)
    access = rbac.access_for(ctx, "default", [name])
    p = auth.Principal("usr-x", f"u-{name}", "default", [name], "session", access=access)
    orch = next(o for o in (getattr(ctx, k, None) for k in ("orchestrator", "assistant")) if o is not None)
    reply = Reply(mode="rules")
    reply.proposals = [{"action": "incident.set_status", "params": {"incident_id": inc.id, "status": "closed", "verdict": "false_positive"},
                        "why": "it repeats every night", "evidence": []}]
    got = orch._store_suggestions(p, "thr-" + "0" * 24, reply)
    assert bool(got) == offered and (offered or any("not suggesting" in w for w in reply.warnings))


def test_a_suggestion_made_before_a_demotion_cannot_be_applied_after_it(desk):
    ctx, _, _ = desk
    inc = incident(ctx, "critical")
    for name, fails in (("soc_l1", True), ("soc_l3", False)):
        p = auth.Principal("usr-x", "ana", "default", [name], "session")
        params = {"incident_id": inc.id, "status": "closed"}
        if fails:
            with pytest.raises(changes.PermissionDeniedError):
                changes.perform(ctx, p, "incident.set_status", params, origin="assistant")
        else:
            changes.perform(ctx, p, "incident.set_status", params, origin="assistant")


# ============================================================================ rules: two-factor, idle time, names
def finish_mfa(c):
    secret = ok(c.post("/api/v1/auth/mfa/setup"))["secret"]
    c.headers["x-ala-csrf"] = ok(c.post("/api/v1/auth/mfa/verify", json={"code": totp.code_at(secret, totp.now_step())}))["csrf"]
    return secret


def test_a_promotion_cannot_skip_two_factor(org):
    ctx, app, boss = org
    ctx.settings.security.require_mfa_roles = ["soc_l3"]
    c = signed_in(ctx, app, "ana", "soc_l1")
    ok(c.get("/api/v1/incidents"))
    ok(boss.patch(f"/api/v1/users/{ctx.store.find_user('default', 'ana')['id']}", json={"roles": ["soc_l3"]}))
    r = c.get("/api/v1/incidents")                                                    # the same session, one request later
    assert r.status_code == 403 and "multi-factor" in r.json()["detail"]
    assert ok(c.get("/api/v1/auth/me"))["mfa_pending"] and ok(c.get("/api/v1/auth/me"))["permissions"] == []
    finish_mfa(c)
    ok(c.get("/api/v1/incidents"))
    assert login(app, "ana")[1].status_code == 401                                    # from now on with a code


def test_a_new_user_sets_a_password_and_then_two_factor(org):
    ctx, app, boss = org
    ctx.settings.security.require_mfa_roles = ["incident_responder"]
    temp = ok(boss.post("/api/v1/users", json=new_user("ira", "incident_responder")), 201)["temporary_password"]
    c, r = login(app, "ira", temp)
    assert r.json()["password_change_required"] and r.json()["mfa_enrollment_required"]
    c.headers["x-ala-csrf"] = ok(c.post("/api/v1/auth/password", json={"current": temp, "new": OWN}))["csrf"]
    me = ok(c.get("/api/v1/auth/me"))
    assert me["mfa_pending"] and not me["password_change_required"] and c.get("/api/v1/incidents").status_code == 403
    finish_mfa(c)
    ok(c.get("/api/v1/incidents"))


def test_two_factor_and_idle_time_of_custom_roles(org):
    ctx, app, boss = org
    ok(boss.post("/api/v1/roles", json=role("Careful", ["incidents:read"], require_mfa=True, idle_minutes=5)), 201)
    add(ctx, "ana", "custom_careful")
    c, r = login(app, "ana")
    assert ok(r)["mfa_enrollment_required"] and c.get("/api/v1/incidents").status_code == 403
    finish_mfa(c)
    ok(c.get("/api/v1/incidents"))
    sid = auth.session_hash(c.cookies["ala_session"])
    ctx.store.update_session(sid, last_seen=to_iso(utcnow() - timedelta(minutes=4)))
    ok(c.get("/api/v1/incidents"))
    ctx.store.update_session(sid, last_seen=to_iso(utcnow() - timedelta(minutes=6)))
    assert c.get("/api/v1/incidents").status_code == 401 == c.get("/api/v1/auth/me").status_code
    # a longer time than the server allows does not count
    ok(boss.put("/api/v1/roles/custom_careful", json=role("Careful", ["incidents:read"], idle_minutes=1440)))
    assert auth._idle_limit(ctx, rbac.access_for(ctx, "default", ["custom_careful"])) == timedelta(minutes=60)


def test_a_custom_role_can_hide_names(org):
    ctx, app, boss = org
    ok(boss.post("/api/v1/roles", json=role("Guest", ["incidents:read", "alerts:read"], mask_identities=True)), 201)
    ok(boss.post("/api/v1/roles", json=role("Watcher", ["incidents:read", "alerts:read"])), 201)
    inc = incident(ctx, "high")
    inc.entities = {"user": ["wilma.brandt"], "ip": ["10.20.30.40"]}
    changes._sign_and_save_incident(ctx, inc)
    seen = {}
    for name in ("guest", "watcher"):
        c = signed_in(ctx, app, name, f"custom_{name}")
        assert ok(c.get("/api/v1/auth/me"))["masked"] is (name == "guest")
        seen[name] = c.get(f"/api/v1/incidents/{inc.id}").text + c.get("/api/v1/incidents").text
    assert "10.20.30.40" in seen["watcher"] and "wilma.brandt" in seen["watcher"]
    assert "10.20.30.40" not in seen["guest"] and "wilma.brandt" not in seen["guest"]


@pytest.mark.parametrize("change", ["role edited", "other role", "disabled", "two-factor now needed", "password reset", "nothing"])
def test_open_connections_end_when_the_rights_change(org, change):
    ctx, app, boss = org
    ok(boss.post("/api/v1/roles", json=role("Night shift", ["alerts:read", "incidents:read"])), 201)
    c = signed_in(ctx, app, "ana", "custom_night_shift")
    uid = ctx.store.find_user("default", "ana")["id"]
    p = auth.Principal(uid, "ana", "default", ["custom_night_shift"], "session", session_hash=auth.session_hash(c.cookies["ala_session"]),
                       access=rbac.access_for(ctx, "default", ["custom_night_shift"]))
    assert auth.still_valid(ctx, p)
    if change == "role edited":
        ok(boss.put("/api/v1/roles/custom_night_shift", json=role("Night shift", ["alerts:read"])))
    elif change == "other role":
        ok(boss.patch(f"/api/v1/users/{uid}", json={"roles": ["soc_l2"]}))
    elif change == "disabled":
        ok(boss.patch(f"/api/v1/users/{uid}", json={"disabled": True}))
    elif change == "two-factor now needed":
        ok(boss.put("/api/v1/roles/custom_night_shift", json=role("Night shift", ["alerts:read", "incidents:read"], require_mfa=True)))
    elif change == "password reset":
        ok(boss.post(f"/api/v1/users/{uid}/reset", json={"password": True}))
    assert auth.still_valid(ctx, p) == (change == "nothing")


# ============================================================================ API tokens
def test_tokens_never_administer(org):
    ctx, app, boss = org
    for roles in (["admin"], ["platform_admin"], ["ingest", "admin"]):
        assert boss.post("/api/v1/tokens", json={"name": "t", "roles": roles, "days": 1}).status_code == 400
    assert boss.post("/api/v1/tokens", json={"name": "t", "roles": ["god"], "days": 1}).status_code == 400
    # one from before this rule keeps working for everything else
    tok = auth.new_token()
    ctx.store.create_token(tenant_id="default", name="old", token_hash=auth.token_hash(ctx, tok), roles=["admin", "platform_admin"],
                           created_by="boss", expires_at=to_iso(utcnow() + timedelta(days=1)))
    c = TestClient(app, headers={"authorization": f"Bearer {tok}"})
    ok(c.get("/api/v1/incidents"))
    ctx.store.create_tenant("acme", "Acme")
    for m, path, (need,) in ROUTES:
        if need in rbac.ADMIN_ONLY:
            assert _call(c, m, path).status_code == 403, (m, path)
            assert _call(c, m, path, headers={"x-ala-tenant": "acme"}).status_code == 403, (m, path)
    assert c.post("/api/v1/auth/password", json={"current": PW, "new": OWN}).status_code == 400


def test_tokens_can_have_custom_and_machine_roles(org):
    ctx, app, boss = org
    ok(boss.post("/api/v1/roles", json=role("Exporter", ["alerts:read"], require_mfa=True)), 201)
    for r, good, bad in (("custom_exporter", "/api/v1/detections", "/api/v1/incidents"), ("monitoring", "/api/v1/metrics", "/api/v1/incidents")):
        t = ok(boss.post("/api/v1/tokens", json={"name": r, "roles": [r], "days": 1}), 201)
        c = TestClient(app, headers={"authorization": f"Bearer {t['token']}"})
        assert c.get(good).status_code == 200 and c.get(bad).status_code == 403
    assert boss.delete("/api/v1/roles/custom_exporter").status_code == 409             # the token still uses it
    ids = [t["id"] for t in ok(boss.get("/api/v1/tokens"))]
    [ok(boss.delete(f"/api/v1/tokens/{i}")) for i in ids]
    ok(boss.delete("/api/v1/roles/custom_exporter"))


# ============================================================================ what the pages need
def test_the_roles_page(org):
    ctx, app, boss = org
    doc = ok(boss.get("/api/v1/roles"))
    names = [r["name"] for r in doc["roles"]]
    assert names[:4] == ["admin", "incident_responder", "soc_l1", "soc_l2"] and "platform_admin" not in names      # one organisation
    assert {p["name"] for p in doc["privileges"]} == set(rbac.PRIVILEGES) and all(p["label"] and p["group"] for p in doc["privileges"])
    assert doc["administrators"] == {"max": 2, "names": ["boss"]}
    assert ok(signed_in(ctx, app, "mia", "soc_manager").get("/api/v1/roles"))["roles"][0]["label"] == "Administrator"
    ctx.settings.security.require_mfa_roles = ["soc_l1"]
    rules = {r["name"]: r["rules"]["require_mfa"] for r in ok(boss.get("/api/v1/roles"))["roles"]}
    assert rules["soc_l1"] and not rules["soc_l2"]


def test_who_an_incident_can_be_passed_to(org):
    ctx, app, boss = org
    for name, r in (("l1", "soc_l1"), ("l3", "soc_l3"), ("hunter", "threat_hunter"), ("viewer", "read_only")):
        add(ctx, name, r)
    add(ctx, "gone", "soc_l2", disabled=True)
    got = {u["username"]: u["roles"] for u in ok(boss.get("/api/v1/assignees"))}
    assert got == {"boss": ["Administrator"], "l1": ["SOC Analyst L1"], "l3": ["SOC Analyst L3"]}


def test_the_overview_counts(org):
    ctx, app, boss = org
    assert ok(boss.get("/api/v1/overview"))["open_total"] == 0
    for sev, n in (("critical", 2), ("high", 1), ("low", 3)):
        for _ in range(n):
            incident(ctx, sev, assignee="boss" if sev == "high" else None)
    incident(ctx, "medium", status="closed")
    o = ok(boss.get("/api/v1/overview?days=7"))
    assert o["open"] == {"low": 3, "medium": 0, "high": 1, "critical": 2} and o["open_total"] == 6
    assert (o["unassigned"], o["assigned_to_me"], o["historical"]) == (5, 1, False)
    assert len(o["alerts_by_day"]) == 7 and o["alerts_by_day"][-1]["day"] == to_iso(utcnow())[:10]
    assert {k: v for k, v in o["alerts_by_day"][-1].items() if k != "day"} == {"low": 3, "medium": 1, "high": 1, "critical": 2}
    assert o["techniques"] == [{"id": "T1110", "name": ctx.attack.technique_name("T1110"), "incidents": 6}]
    assert [boss.get(f"/api/v1/overview?days={d}").status_code for d in (1, 91)] == [422, 422]


# ============================================================================ the command line (also the way back in)
def test_the_command_line(tmp_path, monkeypatch, capsys):
    import json

    from conftest import TEST_KEY

    from ala.cli import main
    monkeypatch.setenv("ALA_TEST_MASTER_KEY", TEST_KEY)
    monkeypatch.setenv("PW_ENV", PW)
    cfg = tmp_path / "ala.json"
    cfg.write_text(json.dumps({"data_dir": str(tmp_path / "d"), "security": {
        "master_key": "env:ALA_TEST_MASTER_KEY", "cookie_secure": False, "require_mfa_roles": [], "login_rate_per_minute": 100_000}}))

    def ala(*args):
        code = main(["--config", str(cfg), "user", *args])
        return code, capsys.readouterr().out
    for u in ("boss", "second"):
        assert ala("create", "--username", u, "--roles", "admin", "--password-env", "PW_ENV")[0] == 0
    for args in (("create", "--username", "third", "--roles", "admin", "--password-env", "PW_ENV"),
                 ("create", "--username", "third", "--roles", "admin", "--temporary"),
                 ("create", "--username", "x1", "--roles", "god", "--temporary"),
                 ("create", "--username", "x1", "--roles", "ingest", "--temporary"),
                 ("reset", "--username", "nobody")):
        with pytest.raises(SystemExit) as e:
            ala(*args)
        assert e.value.code not in (0, None), args
    out = ala("create", "--username", "ana", "--roles", "soc_l1", "--temporary")[1]
    temp = out.strip().rsplit(" ", 1)[-1]
    ctx = build_ctx(tmp_path / "d", security={"require_mfa_roles": [], "login_rate_per_minute": 100_000})
    app = create_app(ctx)
    assert ok(login(app, "ana", temp)[1])["password_change_required"]
    uid = ctx.store.find_user("default", "boss")["id"]
    ctx.store.update_user(uid, mfa_enabled=True, mfa_secret=ctx.keys.encrypt("default", totp.new_secret()))
    assert login(app, "boss")[1].status_code == 401                                     # the phone is gone
    out = ala("reset", "--username", "boss", "--two-factor")[1]
    temp = next(line for line in out.splitlines() if "temporary password" in line).rsplit(" ", 1)[-1]
    assert ok(login(app, "boss", temp)[1])["password_change_required"]
    ala("reset", "--username", "second", "--two-factor-only")
    ok(login(app, "second")[1])
    assert "is disabled" in ala("disable", "--username", "second")[1] and login(app, "second")[1].status_code == 401
    with pytest.raises(SystemExit):
        ala("disable", "--username", "boss")
    ala("enable", "--username", "second")
    ok(login(app, "second")[1])
    listing, roles = ala("list")[1], ala("roles")[1]
    assert "ana" in listing and "temporary password" in listing and "soc_l3" in roles and "Incident Responder" in roles
    ctx.close()


def test_a_compliance_report_shows_who_administers(org):
    from ala.compliance.checks import CHECKS
    ctx, _, boss = org
    ok(boss.post("/api/v1/roles", json=role("Night shift")), 201)
    r = CHECKS["access_review"](ctx, "default", "2026-01-01", "2026-12-31")
    assert r["evidence"]["administrators"] == ["boss"] and "1 administrators (at most 2)" in r["summary"]
    assert r["evidence"]["custom_roles"][0]["role"] == "Night shift"
    ctx.settings.security.require_mfa_roles = ["soc_l3"]
    add(ctx, "lena", "soc_l3")
    assert set(CHECKS["privileged_mfa"](ctx, "default", "", "")["evidence"]["without_mfa"]) == {"boss", "lena"}


def test_names_of_roles_are_encrypted_in_the_database(org):
    ctx, _, boss = org
    ok(boss.post("/api/v1/roles", json=role("Zebra crossing")), 201)
    with ctx.store.engine.connect() as c:
        row = c.execute(text("SELECT label, description, created_by FROM custom_roles")).one()
    assert "Zebra" not in str(row) and "made in a test" not in str(row) and "boss" not in str(row)


_ = accounts, Accounts, Store
