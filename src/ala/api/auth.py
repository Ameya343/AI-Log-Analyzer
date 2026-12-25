"""Authentication and authorisation for the API.

* Browser sessions: random 256-bit session ID in an HttpOnly, SameSite=Strict cookie (Secure in
  production), stored only as a SHA-256 hash; every state-changing request must echo the CSRF token
  in ``X-ALA-CSRF`` (double submit).
* API clients: ``Authorization: Bearer ala_...`` tokens, stored hashed with a server-side pepper, scoped
  to roles and a tenant, with expiry.
* What somebody may do is worked out on every request from their current roles, so a changed role, a changed
  custom role or a promotion to a role that needs two-factor sign-in takes effect at once.
* A session can only reach the pages that fix it while the user still has a temporary password, or while a role
  requires MFA (TOTP) that is not set up yet.
* API tokens never hold the administrator-only privileges (users, roles, organisations).
* Tenant isolation: the tenant always comes from the principal. Only ``platform_admin`` may act on
  another tenant (``X-ALA-Tenant``), and that is audited.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

from fastapi import Depends, HTTPException, Request

from ..security.rbac import ROLE_DEFS, Access, access_for, combine
from ..util.timeutil import parse_time, to_iso, utcnow

SESSION_COOKIE = "ala_session"
CSRF_COOKIE = "ala_csrf"
CSRF_HEADER = "x-ala-csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
_ALWAYS = {"/api/v1/auth/me", "/api/v1/auth/logout"}
_PASSWORD_PATHS = _ALWAYS | {"/api/v1/auth/password"}
_MFA_PATHS = _ALWAYS | {"/api/v1/auth/mfa/setup", "/api/v1/auth/mfa/verify"}


@dataclass
class Principal:
    user_id: str
    username: str
    tenant: str
    roles: list[str]
    kind: str                       # session | token
    mfa_pending: bool = False
    acting_tenant: str | None = None
    session_hash: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)
    access: Access | None = None    # requests always set it; without it only built-in roles count
    password_pending: bool = False  # still has the password an administrator handed out

    def __post_init__(self) -> None:
        if self.access is None:
            self.access = combine(ROLE_DEFS[r] for r in self.roles if r in ROLE_DEFS)

    @property
    def tenant_id(self) -> str:
        return self.acting_tenant or self.tenant

    @property
    def masked(self) -> bool:
        return self.access.rules.mask_identities

    def can(self, permission: str) -> bool:
        return self.access.can(permission)


def token_hash(ctx: Any, token: str) -> str:
    return ctx.keys.mac("api-token", token.encode())


def session_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    return "ala_" + secrets.token_urlsafe(32)


def create_session(ctx: Any, user: dict, ip: str, user_agent: str) -> tuple[str, str, dict]:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = utcnow()
    row = {"id": session_hash(token), "user_id": user["id"], "tenant_id": user["tenant_id"], "created_at": to_iso(now),
           "expires_at": to_iso(now + timedelta(minutes=ctx.settings.security.session_ttl_minutes)),
           "last_seen": to_iso(now), "csrf": csrf, "ip": ip[:64],
           "user_agent": (user_agent or "")[:300], "revoked": False}
    ctx.store.create_session(row)
    return token, csrf, row


def client_ip(request: Request, trusted: list | tuple = ()) -> str:
    """The caller's address. X-Forwarded-For counts only when the direct peer is a trusted proxy, and is
    read right to left past trusted hops, so a client cannot choose its own address by sending the header."""
    import ipaddress

    peer = request.client.host if request.client else "unknown"

    def is_trusted(value: str) -> bool:
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            return False
        return any(ip in net for net in trusted)

    if not trusted or not is_trusted(peer):
        return peer
    hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            return peer                      # malformed chain: fall back to what we can see
        if not is_trusted(hop):
            return hop
    return hops[0] if hops else peer


def _client_ip(request: Request) -> str:
    return client_ip(request, getattr(request.app.state, "trusted_proxies", ()))


def needs_mfa_setup(user: dict, access: Access) -> bool:
    return access.rules.require_mfa and not user["mfa_enabled"]


def _idle_limit(ctx: Any, access: Access) -> timedelta:
    limit = ctx.settings.security.idle_timeout_minutes
    return timedelta(minutes=min(limit, access.rules.idle_minutes or limit))


def principal(request: Request) -> Principal:
    ctx = request.app.state.ctx
    authz = request.headers.get("authorization", "")
    p: Principal | None = None
    if authz.lower().startswith("bearer "):
        tok = authz[7:].strip()
        row = ctx.store.find_token(token_hash(ctx, tok)) if tok.startswith("ala_") else None
        if row is None or row["revoked"] or (row["expires_at"] and row["expires_at"] < to_iso(utcnow())):
            raise HTTPException(401, "invalid or expired token")
        p = Principal(row["id"], f"token:{row['name']}", row["tenant_id"], list(row["roles"]), "token",
                      extra={"token_hash": row["token_hash"]},
                      access=access_for(ctx, row["tenant_id"], row["roles"], token=True))
        ctx.store.update_token(row["id"], row["tenant_id"], last_used=to_iso(utcnow()))
    else:
        cookie = request.cookies.get(SESSION_COOKIE)
        if not cookie:
            raise HTTPException(401, "not authenticated")
        s = ctx.store.get_session(session_hash(cookie))
        now = utcnow()
        if s is None or s["revoked"] or s["expires_at"] < to_iso(now):
            raise HTTPException(401, "session expired")
        user = ctx.store.get_user(s["user_id"])
        if user is None or user["disabled"]:
            raise HTTPException(401, "account disabled")
        access = access_for(ctx, user["tenant_id"], user["roles"])
        if now - parse_time(s["last_seen"]) > _idle_limit(ctx, access):
            ctx.store.update_session(s["id"], revoked=True)
            raise HTTPException(401, "session idle timeout")
        csrf_expected = str(s["csrf"]).removeprefix("mfa:")     # the prefix is from versions before custom roles
        if request.method not in SAFE_METHODS:
            sent = request.headers.get(CSRF_HEADER, "")
            if not sent or not hmac.compare_digest(sent, csrf_expected):
                raise HTTPException(403, "missing or invalid CSRF token")
        p = Principal(user["id"], user["username"], user["tenant_id"], list(user["roles"]), "session",
                      mfa_pending=needs_mfa_setup(user, access), session_hash=s["id"], access=access,
                      password_pending=bool(user["temp_password_until"]))
        if now - parse_time(s["last_seen"]) > timedelta(seconds=60):
            ctx.store.update_session(s["id"], last_seen=to_iso(now))
    if p.password_pending and request.url.path not in _PASSWORD_PATHS:
        raise HTTPException(403, "choose your own password first")
    if p.mfa_pending and not p.password_pending and request.url.path not in _MFA_PATHS:
        raise HTTPException(403, "multi-factor enrolment required")
    acting = request.headers.get("x-ala-tenant")
    if acting and acting != p.tenant:
        if "platform_admin" not in p.roles:
            raise HTTPException(403, "cross-tenant access denied")
        if ctx.store.get_tenant(acting) is None:
            raise HTTPException(404, "unknown tenant")
        p.acting_tenant = acting
        p.access = access_for(ctx, p.tenant, p.roles, acting=True, token=p.kind == "token")
        # every platform-operator access to tenant data is recorded in that tenant's own audit chain
        ctx.audit.record(acting, p.username, "platform.act_as_tenant", f"{request.method} {request.url.path}", {})
    request.state.principal = p
    return p


def still_valid(ctx: Any, p: Principal) -> bool:
    """Whether a principal that was authenticated earlier may go on, for connections that outlive one request.
    Does not count as activity, so an open live view does not keep an idle session alive."""
    now = utcnow()
    if p.kind == "token":
        row = ctx.store.find_token(p.extra.get("token_hash", ""))
        return bool(row) and not row["revoked"] and not (row["expires_at"] and row["expires_at"] < to_iso(now)) \
            and access_for(ctx, p.tenant, row["roles"], acting=bool(p.acting_tenant), token=True) == p.access
    s = ctx.store.get_session(p.session_hash or "")
    user = ctx.store.get_user(p.user_id)
    if s is None or s["revoked"] or s["expires_at"] < to_iso(now) or user is None or user["disabled"]:
        return False
    access = access_for(ctx, p.tenant, user["roles"], acting=bool(p.acting_tenant))
    return access == p.access and now - parse_time(s["last_seen"]) <= _idle_limit(ctx, access) \
        and not user["temp_password_until"] and not needs_mfa_setup(user, access)


def require(permission: str):  # noqa: ANN201
    def dep(p: Principal = Depends(principal)) -> Principal:
        if not p.can(permission):
            raise HTTPException(403, f"permission '{permission}' required")
        return p
    dep.permission = permission  # type: ignore[attr-defined]  # lets tests and docs enumerate route permissions
    return dep
