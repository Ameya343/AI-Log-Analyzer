"""FastAPI application: REST API (FR-INT-3) and the analyst UI.

Security middleware: strict security headers and CSP (no inline scripts, no third-party origins),
request-size limits, per-client rate limits, login throttling and lockout, and an audit record for
every state-changing call.
"""
from __future__ import annotations

import gzip
import io
import json
import logging
import time
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Callable, Literal

from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError

from .. import ATTACK_RELEASE, __version__, changes
from ..accounts import Accounts, AdminLimitError, SignupClosed, SignupError, TakenError
from ..compliance import breach as breach_mod
from ..compliance import reports as reports_mod
from ..compliance.frameworks import load_all as frameworks_all
from ..correlate.pivots import incident_pivots
from ..detect.sigma.convert import NotConvertible, convert
from ..graph.analytics import graph_view
from ..output.alerts import detection_alert, incident_alert, sign_alert
from ..parsers import RawRecord, known_source_types
from ..pcap import PcapAnalyzer
from ..pcap.wireshark import coloring_rules
from ..security import passwords, totp
from ..security.masking import MaskingPolicy, mask_document, redactor_for
from ..security.ratelimit import RateLimiter
from ..security import rbac
from ..security.sanitize import redact_secrets
from ..util.jsonutil import safe_loads
from ..util.timeutil import parse_time, to_iso, utcnow
from . import console, content, siem
from .auth import (CSRF_COOKIE, SESSION_COOKIE, Principal, _client_ip, create_session, needs_mfa_setup, new_token,
                   principal, require, session_hash, token_hash)

log = logging.getLogger("ala.api")
UI_DIR = Path(__file__).resolve().parent.parent / "ui"
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
# Self-contained compliance report: no scripts and no external loads of any kind, but the
# document styles itself with an inline <style> block and inline style="" attributes (bar
# widths, status colours). Those need 'unsafe-inline' for style only; everything else is denied.
REPORT_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
              "base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
VERDICTS = ("true_positive", "false_positive", "benign_true_positive")


# --------------------------------------------------------------------- bodies
class LoginBody(BaseModel):
    username: str = Field(max_length=200)
    password: str = Field(max_length=1024)
    tenant: str | None = Field(default=None, max_length=64)
    totp: str | None = Field(default=None, max_length=10)


class CodeBody(BaseModel):
    code: str = Field(max_length=10)


class SignupBody(BaseModel):
    model_config = ConfigDict(extra="forbid")          # nobody asks for a role or a status here
    username: str = Field(max_length=200)
    email: str = Field(max_length=320)
    password: str = Field(max_length=1024)
    tenant: str | None = Field(default=None, max_length=64)
    setup_code: str | None = Field(default=None, max_length=64)


RoleName = Annotated[str, Field(max_length=64)]


class ApproveBody(BaseModel):
    roles: list[RoleName] = Field(min_length=1, max_length=5)


class PasswordBody(BaseModel):
    current: str = Field(max_length=1024)
    new: str = Field(max_length=1024)


class UserBody(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str | None = Field(default=None, max_length=1024)        # without one, ALA makes a temporary password
    roles: list[RoleName] = Field(min_length=1, max_length=5)
    email: str | None = Field(default=None, max_length=320)


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    roles: list[RoleName] | None = Field(default=None, min_length=1, max_length=5)
    disabled: bool | None = None


class ResetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: bool = False
    two_factor: bool = False


class RulesBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_severity: Literal["low", "medium", "high", "critical"] = "medium"
    max_suppress_days: int = Field(default=0, ge=0, le=365)
    mask_identities: bool = False
    require_mfa: bool = False
    idle_minutes: int | None = Field(default=None, ge=5, le=1440)


class RoleBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str = Field(min_length=2, max_length=60)
    description: str = Field(default="", max_length=300)
    permissions: list[RoleName] = Field(min_length=1, max_length=60)
    rules: RulesBody = Field(default_factory=RulesBody)


class TokenBody(BaseModel):
    name: str = Field(max_length=100)
    roles: list[RoleName] = Field(min_length=1, max_length=5)
    days: int = Field(default=90, ge=1, le=730)


class TenantBody(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str = Field(max_length=200)


class VerdictBody(BaseModel):
    label: Literal["true_positive", "false_positive", "benign_true_positive"]
    comment: str | None = Field(default=None, max_length=4000)


class StatusBody(BaseModel):
    status: Literal["open", "closed"]
    assignee: str | None = Field(default=None, max_length=200)
    verdict: Literal["true_positive", "false_positive", "benign_true_positive"] | None = None


class SuppressionBody(BaseModel):
    entity_type: str | None = Field(default=None, max_length=32)
    entity_value: str | None = Field(default=None, max_length=255)
    technique: str | None = Field(default=None, max_length=32)
    rule_id: str | None = Field(default=None, max_length=128)
    reason: str = Field(min_length=3, max_length=2000)
    days: int = Field(default=7, ge=1, le=365)


class BreachBody(BaseModel):
    frameworks: list[str] | None = None
    aware_at: str | None = None
    notes: str = Field(default="", max_length=4000)
    records_affected: int | None = Field(default=None, ge=0)


class ReportBody(BaseModel):
    framework: str
    start: str
    end: str


class AttestBody(BaseModel):
    statement: str = Field(min_length=5, max_length=2000)


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=1000)


# ------------------------------------------------------------------- helpers
def _audit(ctx: Any, p: Principal, action: str, target: str = "", details: dict | None = None) -> None:
    ctx.audit.record(p.tenant_id, p.username, action, target, details or {})


def _mask_policy(ctx: Any, tenant: str) -> MaskingPolicy:
    return MaskingPolicy(**((ctx.tenant_settings(tenant) or {}).get("masking") or {}))


def _view(ctx: Any, p: Principal, doc: dict[str, Any]) -> dict[str, Any]:
    """Pseudonymise users/IPs and drop raw text for read-only and auditor roles (NFR-9)."""
    if not p.masked:
        return doc
    pol = _mask_policy(ctx, p.tenant_id)
    out = dict(doc)
    if isinstance(out.get("evidence"), list):
        out["evidence"] = [mask_document(e, policy=pol, keys=ctx.keys, tenant=p.tenant_id) for e in out["evidence"]]
    out.pop("pivots", None)
    return redactor_for(ctx, p.tenant_id).redact(out, doc)


# Responses without log data: sign-in, ALA's own accounts and keys, and published reference material.
_UNMASKED_PATHS = ("/api/v1/auth/", "/api/v1/users", "/api/v1/roles", "/api/v1/signups", "/api/v1/tokens", "/api/v1/tenants", "/api/v1/keys/",
                   "/api/v1/attack/", "/api/v1/compliance/frameworks", "/api/v1/integrations/catalog",
                   "/api/v1/assistant/actions", "/api/openapi.json")


async def _mask_response(ctx: Any, request: Request, resp: Any) -> Any:
    """Every JSON response to a masked role passes through the redactor, errors included, so an endpoint that
    forgets to mask cannot leak. Endpoints that sign or stream mask before they do so; masking twice is harmless."""
    p = getattr(request.state, "principal", None)
    if p is None or not p.masked or request.url.path.startswith(_UNMASKED_PATHS) \
            or not resp.headers.get("content-type", "").startswith("application/json"):
        return resp
    body = b"".join([chunk async for chunk in resp.body_iterator])

    def mask() -> bytes:
        return json.dumps(redactor_for(ctx, p.tenant_id).redact(json.loads(body)), ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8", "replace")
    data = await run_in_threadpool(mask) if body else body
    headers = {k: v for k, v in resp.headers.items() if k.lower() != "content-length"}
    return Response(data, status_code=resp.status_code, headers=headers, background=resp.background)


def create_app(ctx: Any) -> FastAPI:
    app = FastAPI(title="AI Log Analyzer", version=__version__, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.ctx = ctx
    import ipaddress
    app.state.trusted_proxies = tuple(ipaddress.ip_network(c, strict=False) for c in ctx.settings.api.trusted_proxies)
    sec = ctx.settings.security
    api_limiter = RateLimiter(sec.api_rate_per_minute)
    login_limiter = RateLimiter(sec.login_rate_per_minute, burst=sec.login_rate_per_minute)
    signup_limiter = RateLimiter(sec.signup_rate_per_hour / 60, burst=sec.signup_rate_per_hour)
    password_limiter = RateLimiter(sec.login_rate_per_minute, burst=sec.login_rate_per_minute)
    people = Accounts(ctx)
    if not hasattr(ctx, "analyst"):
        from ..llm.analyst import Analyst
        ctx.analyst = Analyst(ctx)

    @app.middleware("http")
    async def security(request: Request, call_next):  # noqa: ANN001, ANN202
        ip = _client_ip(request)
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > sec.max_request_bytes:
            return JSONResponse({"detail": "request too large"}, status_code=413)
        if request.url.path.startswith("/api/") and not api_limiter.allow(ip):
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429)
        t0 = time.perf_counter()
        resp = await _mask_response(ctx, request, await call_next(request))
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        if sec.cookie_secure:
            resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        ctx.engine.metrics.inc("ala_api_requests_total")
        ctx.engine.metrics.inc("ala_api_seconds_total", time.perf_counter() - t0)
        return resp

    # ------------------------------------------------------------------ auth
    def start_session(response: Response, request: Request, user: dict) -> str:
        token, csrf, _ = create_session(ctx, user, _client_ip(request), request.headers.get("user-agent", ""))
        response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=sec.cookie_secure, samesite="strict", path="/")
        response.set_cookie(CSRF_COOKIE, csrf, httponly=False, secure=sec.cookie_secure, samesite="strict", path="/")
        return csrf

    def account_errors(fn: Callable[[], Any], missing: str) -> Any:
        """Turns what the accounts module refuses into the right HTTP answer."""
        try:
            return fn()
        except KeyError as exc:
            raise HTTPException(404, missing) from exc
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except (TakenError, AdminLimitError) as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:                       # SignupError, unknown roles and privileges
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/v1/auth/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        ip = _client_ip(request)
        tenant = body.tenant or ctx.settings.default_tenant
        # per-IP first, so a client that is already limited cannot create new per-account buckets
        if not login_limiter.allow(ip) or not login_limiter.allow(f"{ip}:{tenant}:{body.username.lower()}"):
            raise HTTPException(429, "too many login attempts")
        user = ctx.store.find_user(tenant, body.username) or ctx.store.find_user("_platform", body.username)
        now = utcnow()
        # One answer for unknown, wrong, disabled and locked, after the same amount of work: anything else would tell
        # a stranger which usernames exist (only real accounts can be locked).
        generic = HTTPException(401, "wrong username or password, or the account is locked for a while after too many "
                                     "attempts")
        locked = bool(user and user["locked_until"] and user["locked_until"] > to_iso(now))
        right = passwords.verify_password(body.password, user["password_hash"] if user else None)
        if user is None or locked:
            raise generic
        if user["disabled"] or not right:
            fails = (user["failed_attempts"] or 0) + 1
            upd: dict[str, Any] = {"failed_attempts": fails}
            if fails >= sec.login_max_attempts:
                upd["locked_until"] = to_iso(now + timedelta(minutes=sec.lockout_minutes))
                upd["failed_attempts"] = 0
                ctx.audit.record(user["tenant_id"], user["username"], "auth.locked", ip, {})
            ctx.store.update_user(user["id"], **upd)
            ctx.audit.record(user["tenant_id"], user["username"], "auth.login_failed", ip, {})
            raise generic
        if user["status"] != "active":              # only said to someone who knows the password
            raise HTTPException(403, "your account is waiting for an administrator to approve it")
        if user["temp_password_until"] and user["temp_password_until"] < to_iso(now):
            raise HTTPException(403, "this temporary password has expired: ask an administrator for a new one")
        mfa_pending = needs_mfa_setup(user, rbac.access_for(ctx, user["tenant_id"], user["roles"]))
        if user["mfa_enabled"]:
            secret = ctx.keys.decrypt(user["tenant_id"], user["mfa_secret"]).decode()
            ok, step = totp.verify(secret, body.totp or "", last_used_step=user["mfa_last_step"])
            if not ok:
                ctx.audit.record(user["tenant_id"], user["username"], "auth.mfa_failed", ip, {})
                raise HTTPException(401, "invalid or missing one-time code")
            ctx.store.update_user(user["id"], mfa_last_step=step)
        if passwords.needs_rehash(user["password_hash"]):
            ctx.store.update_user(user["id"], password_hash=passwords.hash_password(body.password))
        csrf = start_session(response, request, user)
        ctx.store.update_user(user["id"], failed_attempts=0, locked_until=None, last_login=to_iso(now))
        ctx.audit.record(user["tenant_id"], user["username"], "auth.login", ip, {"mfa_pending": mfa_pending})
        return {"user": user["username"], "tenant": user["tenant_id"], "roles": user["roles"], "csrf": csrf,
                "mfa_enrollment_required": mfa_pending,
                "password_change_required": bool(user["temp_password_until"])}

    @app.get("/api/v1/auth/options")
    def auth_options() -> dict[str, Any]:
        """What the sign-in page needs before anyone has signed in. Says nothing about existing accounts."""
        return {"setup_required": people.setup_required(), "signup": sec.signup, "mode": ctx.settings.mode,
                "password_min_length": sec.password_min_length}

    @app.post("/api/v1/auth/signup", status_code=202)
    def signup(body: SignupBody, request: Request) -> dict[str, str]:
        ip = _client_ip(request)
        if not signup_limiter.allow(ip):
            raise HTTPException(429, "too many sign-up attempts from this address; try again later")
        try:
            if body.setup_code and people.setup_required():
                people.create_first_admin(body.username, body.email, body.password, body.setup_code, ip)
                return {"status": "created", "message": "Administrator account created. You can sign in now."}
            if people.setup_required():
                raise PermissionError("this server has no accounts yet: enter the setup code shown in its terminal")
            people.request(body.tenant or ctx.settings.default_tenant, body.username, body.email, body.password, ip)
        except SignupError as exc:
            raise HTTPException(400, str(exc)) from exc
        except (PermissionError, SignupClosed) as exc:
            raise HTTPException(403, str(exc)) from exc
        return {"status": "requested", "message": "Your request was sent. You can sign in once an administrator has "
                "approved it. If this username or e-mail address already has an account, nothing changes."}

    @app.post("/api/v1/auth/logout")
    def logout(response: Response, p: Principal = Depends(principal)) -> dict[str, str]:
        if p.session_hash:
            ctx.store.update_session(p.session_hash, revoked=True)
        response.delete_cookie(SESSION_COOKIE, path="/")
        response.delete_cookie(CSRF_COOKIE, path="/")
        _audit(ctx, p, "auth.logout")
        return {"status": "ok"}

    @app.get("/api/v1/auth/me")
    def me(p: Principal = Depends(principal)) -> dict[str, Any]:
        user = ctx.store.get_user(p.user_id) if p.kind == "session" else None
        waiting = p.mfa_pending or p.password_pending
        # lets the GUI hide controls the user cannot use; the API still checks every request
        return {"user": p.username, "tenant": p.tenant_id, "roles": p.roles, "mfa_pending": p.mfa_pending,
                "role_labels": people.labels(p.tenant, p.roles), "rules": p.access.rules.to_dict(),
                "password_change_required": p.password_pending, "mfa_enabled": bool(user and user["mfa_enabled"]),
                "email": user["email"] if user else None, "last_login": user["last_login"] if user else None,
                "masked": p.masked, "kind": p.kind, "permissions": [] if waiting else sorted(p.access.permissions),
                "mode": ctx.settings.mode, "password_min_length": sec.password_min_length}

    @app.post("/api/v1/auth/mfa/setup")
    def mfa_setup(p: Principal = Depends(principal)) -> dict[str, str]:
        if p.kind != "session":
            raise HTTPException(400, "MFA is for interactive users")
        user = ctx.store.get_user(p.user_id)
        if user["mfa_enabled"]:
            raise HTTPException(409, "MFA already enabled")
        secret = totp.new_secret()
        ctx.store.update_user(p.user_id, mfa_secret=ctx.keys.encrypt(user["tenant_id"], secret))
        uri = totp.provisioning_uri(secret, f"{p.username}@{user['tenant_id']}")
        return {"secret": secret, "otpauth_uri": uri, "qr": totp.qr_image(uri)}

    @app.post("/api/v1/auth/mfa/verify")
    def mfa_verify(body: CodeBody, request: Request, response: Response, p: Principal = Depends(principal)) -> dict:
        user = ctx.store.get_user(p.user_id)
        if user is None or not user["mfa_secret"]:
            raise HTTPException(400, "run MFA setup first")
        secret = ctx.keys.decrypt(user["tenant_id"], user["mfa_secret"]).decode()
        ok, step = totp.verify(secret, body.code)
        if not ok:
            raise HTTPException(400, "invalid code")
        ctx.store.update_user(p.user_id, mfa_enabled=True, mfa_last_step=step)
        ctx.store.revoke_user_sessions(p.user_id)
        csrf = start_session(response, request, user)
        _audit(ctx, p, "auth.mfa_enabled")
        return {"status": "mfa enabled", "csrf": csrf}

    @app.post("/api/v1/auth/password")
    def change_password(body: PasswordBody, request: Request, response: Response,
                        p: Principal = Depends(principal)) -> dict[str, str]:
        if p.kind != "session":
            raise HTTPException(400, "API tokens have no password")
        if not password_limiter.allow(p.user_id):
            raise HTTPException(429, "too many attempts; wait a minute")
        user = ctx.store.get_user(p.user_id)
        if not passwords.verify_password(body.current, user["password_hash"]):
            _audit(ctx, p, "auth.password_refused")
            raise HTTPException(400, "the current password is wrong")
        if body.new == body.current:
            raise HTTPException(400, "choose a password that differs from the current one")
        problems = passwords.policy_problems(body.new, username=user["username"],
                                             min_length=sec.password_min_length)
        if problems:
            raise HTTPException(400, "password " + "; ".join(problems))
        ctx.store.update_user(p.user_id, password_hash=passwords.hash_password(body.new), temp_password_until=None)
        ctx.store.revoke_user_sessions(p.user_id)               # everywhere else; this browser gets a new session
        csrf = start_session(response, request, user)
        _audit(ctx, p, "auth.password_changed")
        return {"status": "password changed", "csrf": csrf}

    # -------------------------------------------------------- users & tokens
    @app.get("/api/v1/users")
    def users(p: Principal = Depends(require("users:read"))) -> list[dict[str, Any]]:
        now = to_iso(utcnow())
        return [{k: u[k] for k in ("id", "username", "email", "roles", "mfa_enabled", "disabled", "last_login",
                                   "created_at", "temp_password_until")}
                | {"role_labels": people.labels(p.tenant_id, u["roles"]),
                   "locked": bool(u["locked_until"] and u["locked_until"] > now), "you": u["id"] == p.user_id}
                for u in ctx.store.list_users(p.tenant_id)]

    @app.post("/api/v1/users", status_code=201)
    def create_user(body: UserBody, p: Principal = Depends(require("users:write"))) -> dict[str, Any]:
        """Only administrators reach this. The password is temporary: its owner has to replace it."""
        return account_errors(lambda: people.create(
            p.tenant_id, p.username, body.username, body.email, body.roles, password=body.password,
            platform="platform_admin" in p.roles), "not found")

    def managed_user(p: Principal, user_id: str) -> dict[str, Any]:
        u = ctx.store.get_user(user_id)
        if u is None or u["tenant_id"] != p.tenant_id or u["status"] != "active":
            raise HTTPException(404, "not found")
        if "platform_admin" in u["roles"] and "platform_admin" not in p.roles:
            raise HTTPException(403, "only platform admins change platform admins")
        return u

    @app.patch("/api/v1/users/{user_id}")
    def patch_user(user_id: str, body: UserPatch, p: Principal = Depends(require("users:write"))) -> dict[str, str]:
        u = managed_user(p, user_id)

        def change() -> None:
            roles = None if body.roles is None else people.check_roles(p.tenant_id, body.roles,
                                                                       platform="platform_admin" in p.roles)
            if not ctx.store.change_access(p.tenant_id, user_id, roles=roles, disabled=body.disabled):
                raise KeyError(user_id)
            if body.disabled:
                ctx.store.revoke_user_sessions(user_id)
            _audit(ctx, p, "user.updated", u["username"],
                   {**({"roles": roles, "roles_before": u["roles"]} if roles is not None else {}),
                    **({"disabled": body.disabled} if body.disabled is not None else {})})
        account_errors(change, "not found")
        return {"status": "ok"}

    @app.post("/api/v1/users/{user_id}/reset")
    def reset_user(user_id: str, body: ResetBody, p: Principal = Depends(require("users:write"))) -> dict[str, Any]:
        """A new temporary password, or a fresh two-factor setup for somebody who lost their phone."""
        u = managed_user(p, user_id)
        if u["id"] == p.user_id:                        # a stolen session must not be able to switch these off
            raise HTTPException(400, "use My account for your own password; another administrator can reset your "
                                     "two-factor sign-in")
        if not (body.password or body.two_factor):
            raise HTTPException(400, "choose what to reset")
        return people.reset(p.tenant_id, p.username, u, password=body.password, mfa=body.two_factor)

    @app.get("/api/v1/assignees")
    def assignees(p: Principal = Depends(require("incidents:triage"))) -> list[dict[str, Any]]:
        return people.assignees(p.tenant_id)

    # ----------------------------------------------------------------- roles
    @app.get("/api/v1/roles")
    def roles(p: Principal = Depends(require("users:read"))) -> dict[str, Any]:
        return people.roles(p.tenant_id)

    @app.post("/api/v1/roles", status_code=201)
    def add_role(body: RoleBody, p: Principal = Depends(require("roles:write"))) -> dict[str, Any]:
        return account_errors(lambda: people.add_role(p.tenant_id, p.username, **body.model_dump()), "role not found")

    @app.put("/api/v1/roles/{name}")
    def change_role(name: str, body: RoleBody, p: Principal = Depends(require("roles:write"))) -> dict[str, Any]:
        return account_errors(lambda: people.change_role(p.tenant_id, p.username, name, **body.model_dump()),
                              "role not found")

    @app.delete("/api/v1/roles/{name}")
    def delete_role(name: str, p: Principal = Depends(require("roles:write"))) -> dict[str, str]:
        account_errors(lambda: people.delete_role(p.tenant_id, p.username, name), "role not found")
        return {"status": "deleted"}

    @app.get("/api/v1/signups")
    def signups(p: Principal = Depends(require("users:read"))) -> list[dict[str, Any]]:
        return people.pending(p.tenant_id)

    @app.post("/api/v1/signups/{user_id}/approve")
    def approve_signup(user_id: str, body: ApproveBody, p: Principal = Depends(require("users:write"))) -> dict[str, Any]:
        return account_errors(lambda: people.approve(p.tenant_id, p.username, user_id, body.roles,
                                                     platform="platform_admin" in p.roles), "no such sign-up request")

    @app.delete("/api/v1/signups/{user_id}")
    def reject_signup(user_id: str, p: Principal = Depends(require("users:write"))) -> dict[str, str]:
        try:
            people.reject(p.tenant_id, p.username, user_id)
        except KeyError as exc:
            raise HTTPException(404, "no such sign-up request") from exc
        return {"status": "rejected and deleted"}

    @app.get("/api/v1/tokens")
    def tokens(p: Principal = Depends(require("users:write"))) -> list[dict[str, Any]]:
        return ctx.store.list_tokens(p.tenant_id)

    @app.post("/api/v1/tokens", status_code=201)
    def create_token(body: TokenBody, p: Principal = Depends(require("users:write"))) -> dict[str, Any]:
        roles = account_errors(lambda: rbac.validate_roles(body.roles, ctx, p.tenant_id), "not found")
        if rbac.is_admin(roles):
            raise HTTPException(400, "API tokens cannot be administrators: choose the narrowest role that fits, or make "
                                     "one")
        tok = new_token()
        row = ctx.store.create_token(tenant_id=p.tenant_id, name=body.name, token_hash=token_hash(ctx, tok),
                                     roles=roles, created_by=p.username,
                                     expires_at=to_iso(utcnow() + timedelta(days=body.days)))
        _audit(ctx, p, "token.created", body.name, {"roles": roles, "days": body.days})
        return {"id": row["id"], "token": tok, "expires_at": row["expires_at"],
                "note": "Shown once. Store it in your secret manager."}

    @app.delete("/api/v1/tokens/{token_id}")
    def revoke_token(token_id: str, p: Principal = Depends(require("users:write"))) -> dict[str, str]:
        if not ctx.store.update_token(token_id, p.tenant_id, revoked=True):
            raise HTTPException(404, "not found")
        _audit(ctx, p, "token.revoked", token_id)
        return {"status": "revoked"}

    # ---------------------------------------------------------------- tenants
    @app.get("/api/v1/tenants")
    def tenants(p: Principal = Depends(require("tenants:read"))) -> list[dict[str, Any]]:
        return [{"id": t["id"], "name": t["name"], "status": t["status"], "created_at": t["created_at"]}
                for t in ctx.store.list_tenants() if t["id"] != "_platform"]

    @app.post("/api/v1/tenants", status_code=201)
    def create_tenant(body: TenantBody, p: Principal = Depends(require("tenants:write"))) -> dict[str, str]:
        if ctx.store.get_tenant(body.id):
            raise HTTPException(409, "tenant exists")
        try:
            ctx.check_new_tenant()
        except Exception as exc:                 # LicenseError: at the organisation limit for this edition
            raise HTTPException(402, str(exc)) from exc
        ctx.store.create_tenant(body.id, body.name, {"frameworks": ctx.settings.compliance.frameworks})
        ctx.audit.record("_platform", p.username, "tenant.created", body.id, {})
        ctx.audit.record(body.id, p.username, "tenant.created", body.id, {})
        return {"id": body.id}

    @app.get("/api/v1/settings")
    def get_settings(p: Principal = Depends(require("settings:write"))) -> dict[str, Any]:
        return ctx.tenant_settings(p.tenant_id)

    @app.patch("/api/v1/settings")
    def patch_settings(body: dict[str, Any] = Body(...), p: Principal = Depends(require("settings:write"))) -> dict:
        allowed = {"notify", "masking", "frameworks", "retention_days", "alert_threshold", "llm", "business_hours"}
        bad = set(body) - allowed
        if bad:
            raise HTTPException(400, f"unknown settings: {sorted(bad)}")
        if "masking" in body:
            MaskingPolicy(**body["masking"])
        if "frameworks" in body and set(body["frameworks"]) - set(frameworks_all()):
            raise HTTPException(400, "unknown framework")
        cur = ctx.tenant_settings(p.tenant_id)
        cur.update(body)
        ctx.store.update_tenant(p.tenant_id, settings=cur)
        _audit(ctx, p, "settings.updated", "", {"keys": sorted(body)})
        return cur

    # -------------------------------------------------------------- incidents
    @app.get("/api/v1/incidents")
    def incidents(status: str | None = "open", min_score: int | None = None, severity: str | None = None,
                  q: str | None = Query(default=None, max_length=200), limit: int = Query(100, le=500),
                  offset: int = 0, p: Principal = Depends(require("incidents:read"))) -> list[dict[str, Any]]:
        rows = ctx.store.list_incidents(p.tenant_id, status=status or None, min_score=min_score, severity=severity,
                                        q=q, limit=limit, offset=offset)
        return [_view(ctx, p, {k: getattr(i, k) for k in ("id", "title", "score", "severity", "status", "first_seen",
                                                         "last_seen", "techniques", "tactics", "summary", "assignee",
                                                         "verdict", "breach")}
                      | {"detections": len(i.detection_ids), "entities": i.entities}) for i in rows]

    @app.get("/api/v1/overview")
    def overview(days: int = Query(14, ge=2, le=90), p: Principal = Depends(require("incidents:read"))) -> dict:
        """The numbers on the first page."""
        return {**ctx.store.overview(p.tenant_id, p.username, days), "techniques": [
            {"id": t, "name": ctx.attack.technique_name(t), "incidents": n}
            for t, n in ctx.store.open_techniques(p.tenant_id)[:8]]}

    def _incident_or_404(p: Principal, inc_id: str):  # noqa: ANN202
        inc = ctx.store.get_incident(p.tenant_id, inc_id)
        if inc is None:
            raise HTTPException(404, "incident not found")
        return inc

    @app.get("/api/v1/incidents/{inc_id}")
    def incident(inc_id: str, p: Principal = Depends(require("incidents:read"))) -> dict[str, Any]:
        inc = _incident_or_404(p, inc_id)
        dets = sorted(ctx.store.get_detections(p.tenant_id, inc.detection_ids), key=lambda d: d.first_seen)
        out = _view(ctx, p, {**inc.to_dict(), "pivots": incident_pivots(dets)})
        out["detections"] = [_view(ctx, p, d.to_dict()) for d in dets]
        out["llm"] = ctx.store.kv_get(p.tenant_id, f"llm:summary:{inc_id}")
        out["signature_valid"] = ctx.keys.verify(p.tenant_id, {k: v for k, v in inc.to_dict().items()
                                                                if k != "signature"}, inc.signature)
        return out

    # State changes go through ala.changes: permission check, before/after snapshot, signed change record,
    # rollback from the Change history page.
    @app.post("/api/v1/incidents/{inc_id}/status")
    def incident_status(inc_id: str, body: StatusBody, p: Principal = Depends(require("incidents:triage"))) -> dict:
        inc = _incident_or_404(p, inc_id)
        action, params = "incident.set_status", body.model_dump()
        if body.assignee and not body.verdict and body.status == inc.status:
            action, params = "incident.assign", {"assignee": body.assignee}      # only the owner changes: say so in the history
        row, result = console.perform(ctx, p, action, {"incident_id": inc_id, **params})
        _audit(ctx, p, "incident.status", inc_id, body.model_dump())
        return {"status": body.status, **result, "change_id": row["id"]}

    @app.post("/api/v1/incidents/{inc_id}/verdict")
    def incident_verdict(inc_id: str, body: VerdictBody, p: Principal = Depends(require("incidents:triage"))) -> dict:
        _incident_or_404(p, inc_id)
        row, result = console.perform(ctx, p, "incident.verdict", {"incident_id": inc_id, **body.model_dump()})
        _audit(ctx, p, "incident.verdict", inc_id, {"label": body.label})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/incidents/{inc_id}/breach", status_code=201)
    def declare_breach(inc_id: str, body: BreachBody, p: Principal = Depends(require("incidents:breach"))) -> dict:
        _incident_or_404(p, inc_id)
        return breach_mod.declare(ctx, p.tenant_id, inc_id, p.username, frameworks=body.frameworks,
                                  aware_at=body.aware_at, notes=body.notes, records_affected=body.records_affected)

    @app.get("/api/v1/incidents/{inc_id}/graph")
    def incident_graph(inc_id: str, depth: int = Query(2, ge=1, le=4),
                       p: Principal = Depends(require("graph:read"))) -> dict[str, Any]:
        inc = _incident_or_404(p, inc_id)
        centers = [f"{t}:{str(v).lower()}" for t, vals in (inc.core_entities or inc.entities).items() for v in vals]
        crit = {a["name"] for a in ctx.enricher.assets.entries if a["criticality"] >= 0.75 and a.get("name")}
        return graph_view(ctx.store, p.tenant_id, center=centers[:30], depth=depth, critical_hosts=crit,
                          host_for_ip=ctx.enricher.host_for_ip)

    @app.get("/api/v1/incidents/{inc_id}/wireshark")
    def incident_wireshark(inc_id: str, p: Principal = Depends(require("events:read_raw"))) -> dict[str, Any]:
        inc = _incident_or_404(p, inc_id)
        dets = ctx.store.get_detections(p.tenant_id, inc.detection_ids)
        filters = [d.pivots.get("wireshark_filter") for d in dets if d.pivots.get("wireshark_filter")]
        return {"display_filter": " || ".join(f"({f})" for f in filters[:10]), "coloring_rules": coloring_rules([inc])}

    @app.post("/api/v1/incidents/{inc_id}/llm/summary")
    def llm_summary(inc_id: str, p: Principal = Depends(require("llm:use"))) -> dict[str, Any]:
        _incident_or_404(p, inc_id)
        from ..llm.providers import LLMError
        try:
            return ctx.analyst.summarize_incident(p.tenant_id, inc_id, p.username)
        except LLMError as exc:
            raise HTTPException(503, str(exc)) from exc

    @app.post("/api/v1/incidents/{inc_id}/llm/ask")
    def llm_ask(inc_id: str, body: AskBody, p: Principal = Depends(require("llm:use"))) -> dict[str, Any]:
        _incident_or_404(p, inc_id)
        from ..llm.providers import LLMError
        try:
            return ctx.analyst.ask(p.tenant_id, inc_id, body.question, p.username)
        except LLMError as exc:
            raise HTTPException(503, str(exc)) from exc

    @app.get("/api/v1/incidents/{inc_id}/alert")
    def incident_alert_doc(inc_id: str, p: Principal = Depends(require("incidents:read"))) -> dict[str, Any]:
        doc = incident_alert(_incident_or_404(p, inc_id), ctx.attack)
        if p.masked:                                    # mask first: the signature must cover what is returned
            doc = redactor_for(ctx, p.tenant_id).redact(doc)
        return sign_alert(doc, ctx.keys)

    # ------------------------------------------------------------- detections
    @app.get("/api/v1/detections")
    def detections(status: str | None = None, min_score: int | None = None, severity: str | None = None,
                   q: str | None = Query(default=None, max_length=200), limit: int = Query(100, le=500),
                   offset: int = 0, p: Principal = Depends(require("alerts:read"))) -> list[dict[str, Any]]:
        rows = ctx.store.list_detections(p.tenant_id, status=status, min_score=min_score, severity=severity, q=q,
                                         limit=limit, offset=offset)
        return [_view(ctx, p, d.to_dict()) for d in rows]

    @app.get("/api/v1/detections/{det_id}")
    def detection(det_id: str, p: Principal = Depends(require("alerts:read"))) -> dict[str, Any]:
        d = ctx.store.get_detection(p.tenant_id, det_id)
        if d is None:
            raise HTTPException(404, "detection not found")
        out = _view(ctx, p, d.to_dict())
        if not p.masked:
            out["alert"] = detection_alert(d, ctx.attack)
        return out

    @app.post("/api/v1/detections/{det_id}/verdict")
    def detection_verdict(det_id: str, body: VerdictBody, p: Principal = Depends(require("alerts:triage"))) -> dict:
        row, result = console.perform(ctx, p, "detection.verdict", {"detection_id": det_id, **body.model_dump()})
        _audit(ctx, p, "detection.verdict", det_id, {"label": body.label})
        return {**result, "change_id": row["id"]}

    # ----------------------------------------------------------------- events
    @app.get("/api/v1/events/{event_id}")
    def event(event_id: str, p: Principal = Depends(require("alerts:read"))) -> dict[str, Any]:
        rows = ctx.store.get_events(p.tenant_id, [event_id])
        if not rows:
            raise HTTPException(404, "event not found")
        row = rows[0]
        doc = json.loads(row["doc"])
        if p.can("events:read_raw") and row["raw"]:
            doc.setdefault("event", {})["original"] = redact_secrets(ctx.keys.decrypt(p.tenant_id, row["raw"]).decode(
                "utf-8", "replace"))
            _audit(ctx, p, "event.read_raw", event_id)
        else:
            doc = mask_document(doc, policy=_mask_policy(ctx, p.tenant_id), keys=ctx.keys, tenant=p.tenant_id)
        return doc

    @app.get("/api/v1/events")
    def events(host: str | None = None, user: str | None = None, ip: str | None = None, action: str | None = None,
               start: str | None = None, end: str | None = None, limit: int = Query(100, le=1000),
               p: Principal = Depends(require("events:read_raw"))) -> list[dict[str, Any]]:
        rows = ctx.store.search_events(p.tenant_id, host=host, user=user, ip=ip, action=action, start=start, end=end,
                                       limit=limit)
        return [json.loads(r["doc"]) for r in rows]

    # ------------------------------------------------------------ graph/entities
    @app.get("/api/v1/graph")
    def graph(center: str | None = Query(default=None, max_length=300), depth: int = Query(2, ge=1, le=4),
              hours: int = Query(168, ge=1, le=24 * 90), p: Principal = Depends(require("graph:read"))) -> dict:
        since = to_iso(utcnow() - timedelta(hours=hours))
        latest = ctx.store.list_incidents(p.tenant_id, status=None, limit=1)
        if latest and latest[0].last_seen < since:  # replayed or historical data: anchor on the newest incident
            since = to_iso(parse_time(latest[0].last_seen) - timedelta(hours=hours))
        crit = {a["name"] for a in ctx.enricher.assets.entries if a["criticality"] >= 0.75 and a.get("name")}
        if center and p.masked:
            center = changes.real_key(ctx, p.tenant_id, center)
        return graph_view(ctx.store, p.tenant_id, center=[center] if center else None, depth=depth, since=since,
                          critical_hosts=crit, host_for_ip=ctx.enricher.host_for_ip)

    @app.get("/api/v1/entities")
    def entities(q: str = Query("", max_length=200), type: str | None = None,
                 p: Principal = Depends(require("graph:read"))) -> list[dict[str, Any]]:
        return ctx.store.search_entities(p.tenant_id, q, type)

    # ----------------------------------------------------------- suppressions
    @app.get("/api/v1/suppressions")
    def suppressions(p: Principal = Depends(require("alerts:read"))) -> list[dict[str, Any]]:
        return ctx.store.active_suppressions(p.tenant_id)

    @app.post("/api/v1/suppressions", status_code=201)
    def add_suppression(body: SuppressionBody, p: Principal = Depends(require("suppressions:write"))) -> dict:
        if not (body.entity_value or body.technique or body.rule_id):
            raise HTTPException(400, "a suppression must name an entity, technique or rule")
        change, row = console.perform(ctx, p, "suppression.add", body.model_dump())
        _audit(ctx, p, "suppression.created", row["id"], body.model_dump())
        return {**row, "change_id": change["id"]}

    @app.delete("/api/v1/suppressions/{sup_id}")
    def del_suppression(sup_id: str, p: Principal = Depends(require("suppressions:write"))) -> dict[str, str]:
        change, result = console.perform(ctx, p, "suppression.remove", {"suppression_id": sup_id[:40]})
        _audit(ctx, p, "suppression.deleted", sup_id)
        return {**result, "change_id": change["id"]}

    # ----------------------------------------------------------------- ingest
    @app.post("/api/v1/ingest/{source_type}", status_code=202)
    async def ingest(source_type: str, request: Request, source: str = Query("https", max_length=100),
                     p: Principal = Depends(require("ingest:write"))) -> dict[str, Any]:
        if source_type.lower() not in known_source_types():
            raise HTTPException(400, f"unknown source type; known: {', '.join(known_source_types())}")
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > sec.max_request_bytes:
                raise HTTPException(413, "request too large")
        if request.headers.get("content-encoding", "").lower() == "gzip":
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
                    raw = gz.read(sec.max_decompressed_bytes + 1)
            except OSError as exc:
                raise HTTPException(400, "bad gzip body") from exc
            if len(raw) > sec.max_decompressed_bytes:
                raise HTTPException(413, "decompressed body too large")
        text = raw.decode("utf-8", errors="replace")
        payloads: list[Any] = []
        stripped = text.lstrip()
        if stripped.startswith("["):
            try:
                payloads = list(safe_loads(text, max_bytes=sec.max_decompressed_bytes))
            except ValueError as exc:
                raise HTTPException(400, "invalid JSON array") from exc
        else:
            payloads = [line for line in text.splitlines() if line.strip()]
        sid = f"https:{source}"[:128]
        records = [RawRecord(p.tenant_id, sid, source_type, pl, meta={"origin": "shipper"}) for pl in payloads[:100_000]]
        # the pipeline is CPU-bound: run it off the event loop so the API and UI stay responsive
        res = await run_in_threadpool(ctx.engine.process, records)
        return {"accepted": len(records), "events": res.events, "failed": res.failures,
                "detections": len(res.detections)}

    @app.post("/api/v1/ingest-pcap", status_code=202)
    async def ingest_pcap(file: UploadFile = File(...), sensor: str = Query("upload", max_length=60),
                          p: Principal = Depends(require("ingest:write"))) -> dict[str, Any]:
        data = await file.read(sec.max_request_bytes + 1)
        if len(data) > sec.max_request_bytes:
            raise HTTPException(413, "capture too large; use the pcap folder connector for big files")
        analyzer = PcapAnalyzer(sensor)
        try:
            evs = await run_in_threadpool(analyzer.analyze_file, io.BytesIO(data))
        except ValueError as exc:
            raise HTTPException(400, f"not a valid capture: {exc}") from exc
        res = await run_in_threadpool(ctx.engine.process, analyzer.records(evs, p.tenant_id, f"pcap:{sensor}"))
        _audit(ctx, p, "ingest.pcap", file.filename or "", analyzer.stats)
        return {"packets": analyzer.stats["packets"], "events": res.events, "packet_alerts": analyzer.stats["alerts"],
                "detections": len(res.detections)}

    # ---------------------------------------------------------- attack/rules
    content.install(app, ctx)
    siem.install(app, ctx)

    @app.get("/api/v1/rules/{rule_id}/convert", response_class=PlainTextResponse)
    def rule_convert(rule_id: str, target: Literal["splunk", "eql", "esql", "opensearch", "wazuh"] = "splunk",
                     p: Principal = Depends(require("rules:read"))) -> str:
        r = next((x for x in ctx.visible_rules(p.tenant_id)[0] if rule_id in (x.id, x.local_id)), None)
        if r is None:
            raise HTTPException(404, "rule not found")
        try:
            return convert(r, target)
        except NotConvertible as exc:
            return f"This rule cannot be used there without changing what it detects: {exc}.\n"

    # ----------------------------------------------------------------- models
    @app.get("/api/v1/models")
    def models(p: Principal = Depends(require("models:read"))) -> list[dict[str, Any]]:
        return [m for m in ctx.registry.list() if m["tenant_id"] in (None, p.tenant_id)]

    @app.post("/api/v1/models/{model_id}/approve")
    def approve_model(model_id: str, override_reason: str | None = Body(default=None, embed=True),
                      p: Principal = Depends(require("models:approve"))) -> dict[str, Any]:
        row = next((m for m in ctx.registry.list() if m["id"] == model_id), None)
        if row is None or row["tenant_id"] not in (None, p.tenant_id):
            raise HTTPException(404, "model not found")
        if row["tenant_id"] is None and ctx.settings.mode == "multi" and "platform_admin" not in p.roles:
            raise HTTPException(403, "global models are approved by platform admins")
        try:
            out = ctx.registry.approve(model_id, p.username, override_reason=override_reason)
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"id": out["id"], "status": "active"}

    # ------------------------------------------------------------- compliance
    @app.get("/api/v1/compliance/frameworks")
    def frameworks(p: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return [{"id": f["id"], "name": f["name"], "controls": len(f["controls"]), "note": f.get("note"),
                 "retention_days": f.get("retention_days")} for f in frameworks_all().values()]

    @app.post("/api/v1/compliance/reports", status_code=201)
    def make_report(body: ReportBody, p: Principal = Depends(require("compliance:read"))) -> dict[str, Any]:
        if body.framework not in frameworks_all():
            raise HTTPException(404, "unknown framework")
        try:
            start, end = to_iso(parse_time(body.start)), to_iso(parse_time(body.end))
        except ValueError as exc:
            raise HTTPException(400, "bad period") from exc
        rep = reports_mod.build(ctx, p.tenant_id, body.framework, start, end, p.username)
        return {"id": rep["id"], "summary": rep["summary"], "sha256": rep["sha256"]}

    @app.get("/api/v1/compliance/reports")
    def list_reports(p: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return ctx.store.list_reports(p.tenant_id)

    @app.get("/api/v1/compliance/reports/{report_id}")
    def get_report(report_id: str, format: Literal["json", "html", "csv"] = "json",
                   p: Principal = Depends(require("compliance:read"))) -> Response:
        row = ctx.store.get_report(p.tenant_id, report_id)
        if row is None:
            raise HTTPException(404, "report not found")
        valid = reports_mod.verify(ctx, p.tenant_id, report_id)
        if format == "html":
            return HTMLResponse(reports_mod.to_html(row["content"], row["sha256"], row["signature"]),
                                headers={"Content-Security-Policy": REPORT_CSP})
        if format == "csv":
            return PlainTextResponse(reports_mod.to_csv(row["content"]), media_type="text/csv",
                                     headers={"Content-Disposition": f"attachment; filename={report_id}.csv"})
        return JSONResponse({**row["content"], "sha256": row["sha256"], "signature": row["signature"],
                             "signature_valid": valid, "attestations": row["attestations"]})

    @app.post("/api/v1/compliance/reports/{report_id}/attest")
    def attest(report_id: str, body: AttestBody, p: Principal = Depends(require("reports:attest"))) -> dict:
        try:
            return reports_mod.attest(ctx, p.tenant_id, report_id, p.username, body.statement)
        except KeyError as exc:
            raise HTTPException(404, "report not found") from exc

    @app.get("/api/v1/compliance/audit")
    def audit_log(start: str | None = None, end: str | None = None, limit: int = Query(500, le=5000),
                  p: Principal = Depends(require("audit:read"))) -> list[dict[str, Any]]:
        return ctx.store.audit_rows(p.tenant_id, start, end, limit)

    @app.get("/api/v1/compliance/audit/verify")
    def audit_verify(p: Principal = Depends(require("audit:read"))) -> dict[str, Any]:
        return ctx.audit.verify(p.tenant_id)

    @app.get("/api/v1/compliance/breaches")
    def breaches(p: Principal = Depends(require("compliance:read"))) -> list[dict[str, Any]]:
        return ctx.store.list_breaches(p.tenant_id)

    @app.post("/api/v1/compliance/breaches/{breach_id}/tasks/{task_id}/done")
    def breach_done(breach_id: str, task_id: str, reference: str = Body("", embed=True, max_length=300),
                    p: Principal = Depends(require("incidents:breach"))) -> dict[str, Any]:
        try:
            return breach_mod.complete_task(ctx, p.tenant_id, breach_id, task_id, p.username, reference)
        except KeyError as exc:
            raise HTTPException(404, "not found") from exc

    # ---------------------------------------------------------------- health
    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        # unauthenticated (load balancers, probes): no version string, which would help fingerprinting
        return {"status": "ok"}

    @app.get("/api/v1/health/sources")
    def health_sources(p: Principal = Depends(require("health:read"))) -> dict[str, Any]:
        rows = ctx.store.list_source_health(p.tenant_id)
        held = ctx.store.list_quarantine(p.tenant_id, 1000)
        return {"sources": rows, "quarantined_recent": len(held),
                "refused": [{"source": q["source_id"], "at": q["received_at"], "reason": q["reason"]}
                            for q in held if str(q["reason"]).startswith("refused")][:10],
                "rules_loaded": sum(map(len, ctx.active_rules(p.tenant_id))),
                "rule_errors": [e for e in ctx.rule_errors if not e.startswith("pattern ")
                                or e.startswith(f"pattern {p.tenant_id}/")], "attack_release": ctx.attack.release,
                "models": [m["id"] for m in ctx.registry.list() if m["status"] == "active"]}

    @app.get("/api/v1/metrics", response_class=PlainTextResponse)
    def metrics(p: Principal = Depends(require("metrics:read"))) -> str:
        extra = {}
        if ctx.writer_pool:
            for name, st in ctx.writer_pool.stats.items():
                extra[f'ala_writer_spooled{{writer="{name}"}}'] = st["spooled"]
        return ctx.engine.metrics.render(extra)

    @app.get("/api/v1/notifications")
    def notifications(p: Principal = Depends(require("settings:write"))) -> list[dict[str, Any]]:
        return ctx.store.list_notifications(p.tenant_id)

    @app.get("/api/v1/keys/public", response_class=PlainTextResponse)
    def public_key(p: Principal = Depends(principal)) -> str:
        return ctx.keys.public_key_pem(p.tenant_id)

    @app.get("/api/v1/llm/status")
    def llm_status(p: Principal = Depends(require("llm:use"))) -> dict[str, Any]:
        from ..llm.hardware import detect
        from ..llm.providers import OllamaProvider
        from ..llm.selector import advice, recommend
        hw = detect()
        installed: list[dict[str, Any]] = []
        if ctx.settings.llm.provider == "ollama":
            try:
                installed = OllamaProvider("probe", ctx.settings.llm.endpoint, timeout=5).list_models()
            except Exception:  # noqa: BLE001
                installed = []
        measured = ctx.store.kv_get("_platform", "llm_benchmark", {}) or {}
        recs = recommend(hw, measured={k: v.get("score") for k, v in measured.items() if isinstance(v, dict)},
                         installed={m["name"] for m in installed if m["local"]})
        cfg = ctx.settings.llm
        return {"config": {"enabled": cfg.enabled, "provider": cfg.provider, "model": cfg.model,
                           "allow_remote": cfg.allow_remote, "mask_remote": cfg.mask_remote},
                "hardware": hw.to_dict(), "installed": installed, "recommendations": [r.to_dict() for r in recs[:8]],
                "advice": advice(hw, recs), "benchmarks": measured}

    # -------------------------------------------------------------------- UI
    @app.get("/", include_in_schema=False)
    def ui_index() -> FileResponse:
        return FileResponse(UI_DIR / "index.html", media_type="text/html")

    @app.get("/ui/{name}", include_in_schema=False)
    def ui_file(name: str) -> FileResponse:
        allowed = {"styles.css": "text/css", "icon.svg": "image/svg+xml", **{f"{x}.js": "application/javascript" for x in (
            "theme", "graph", "app", "overview", "console", "content", "siem", "admin", "notify")}}
        if name not in allowed:
            raise HTTPException(404)
        return FileResponse(UI_DIR / name, media_type=allowed[name])

    console.register(app, ctx)
    _ = ATTACK_RELEASE, timedelta
    return app
