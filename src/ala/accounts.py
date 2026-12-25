"""Creating login accounts and roles. Only administrators can do either.

* An **administrator creates the account** and chooses its role. ALA makes a temporary password that is shown once,
  works for a few days, and only lets its owner choose a password of their own.
* An organisation has **at most two administrators** (the store enforces it) and always keeps at least one.
* **Custom roles** are made from the same privileges as the built-in ones, minus the administrator-only ones.
* Sign-up on the sign-in page is **off** unless ``security.signup: approval`` is set. Even then it is only a
  request: a *pending* account that cannot sign in until an administrator approves it and chooses its role.
* The **first administrator** of a new installation needs a one-time setup code that only the server shows (in
  the terminal or container log, or with ``ala user setup-code``). It stops working once an account exists.
* The answer to a sign-up is always the same, so the form cannot be used to find out which usernames, e-mail
  addresses or organisations exist. What really happened is in the audit log.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError

from .security import passwords, rbac
from .security.sanitize import single_line
from .store.db import AdminLimitError
from .util.timeutil import to_iso, utcnow

USERNAME = r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$"
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,250}[A-Za-z0-9])?$")
_RESERVED = {"system", "cli", "ala", "orchestrator", "assistant", "platform", "anonymous", "unknown", "nobody", "token"}
_NONCE = ("_platform", "setup_nonce")
_LABEL = re.compile(r"^[^\W_][\w .,&()/+'-]{1,59}$")
_BUILTIN_NAMES = {rbac.custom_name(x) for r in rbac.ROLE_DEFS.values() for x in (r.name, r.label)}


class SignupError(ValueError):
    """Something the person filling in the form can fix."""


class SignupClosed(RuntimeError):
    pass


class TakenError(Exception):
    """The name is in use, or something still depends on what should be removed."""


def check_username(username: str) -> None:
    if not re.fullmatch(USERNAME, username):
        raise SignupError("the username must be 2 to 64 characters: letters, digits, dot, dash, underscore or @, "
                          "starting with a letter or digit")
    if username.lower() in _RESERVED:
        raise SignupError("this username is reserved; choose another one")


def check_email(email: str) -> None:
    if not _EMAIL.fullmatch(email) or ".." in email or "." not in email.rsplit("@", 1)[-1]:
        raise SignupError("enter a valid e-mail address")


def check_form(username: str, email: str, password: str, min_length: int) -> None:
    check_username(username)
    check_email(email)
    problems = passwords.policy_problems(password, username=username, min_length=min_length)
    if email.split("@")[0].lower() in password.lower() and len(email.split("@")[0]) >= 4:
        problems.append("must not contain your e-mail address")
    if problems:
        raise SignupError("the password " + "; ".join(problems))


class Accounts:
    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self.sec = ctx.settings.security

    # ------------------------------------------------------------ first administrator
    def setup_required(self) -> bool:
        return self.ctx.store.count_accounts() == 0

    def setup_code(self) -> str | None:
        """The same on every replica and after a restart; derived from the master key, never stored."""
        return self._setup()[1]

    def _setup(self) -> tuple[str, str | None]:
        if not self.setup_required():
            return "", None
        nonce = self.ctx.store.kv_setdefault(*_NONCE, secrets.token_hex(16))
        mac = hmac.new(self.ctx.keys.derive("_accounts", "setup-code"), str(nonce).encode(), hashlib.sha256).digest()
        code = base64.b32encode(mac).decode()[:20]                       # 100 bits
        return str(nonce), "-".join(code[i:i + 5] for i in range(0, 20, 5))

    def create_first_admin(self, username: str, email: str, password: str, code: str, ip: str) -> dict[str, Any]:
        check_form(username, email, password, self.sec.password_min_length)
        nonce, want = self._setup()
        given = re.sub(r"[^A-Z2-7]", "", code.upper())
        if want is None or not hmac.compare_digest(given, want.replace("-", "")):
            self.ctx.audit.record(None, "system", "account.setup_refused", ip, {})
            raise PermissionError("the setup code is not correct")
        hashed = passwords.hash_password(password)
        # Two requests with the same code at once: one wins. It has to be *this* code's nonce, because a third
        # request may already have started the next one.
        if not self.ctx.store.kv_take(*_NONCE, nonce):
            raise PermissionError("the setup code was just used")
        roles = ["admin"] if self.ctx.settings.mode == "single" else ["admin", "platform_admin"]
        tenant = self.ctx.settings.default_tenant
        try:
            u = self.ctx.store.create_user(tenant_id=tenant, username=username, email=email, roles=roles,
                                           password_hash=hashed)
        except IntegrityError as exc:                                    # a pending request holds the name
            raise SignupError("this username is taken; choose another one") from exc
        self.ctx.audit.record(tenant, username, "account.first_admin", username, {"roles": roles, "ip": ip})
        return u

    # ---------------------------------------------------------------- sign-up requests
    def purge(self) -> int:
        """Requests nobody decided on are deleted, with the personal data in them."""
        return self.ctx.store.purge_signups(to_iso(utcnow() - timedelta(days=self.sec.signup_expire_days)))

    def request(self, tenant: str, username: str, email: str, password: str, ip: str) -> None:
        if self.sec.signup == "off":
            raise SignupClosed("sign-up is switched off; ask your administrator for an account")
        check_form(username, email, password, self.sec.password_min_length)
        self.purge()
        store = self.ctx.store
        hashed = passwords.hash_password(password)        # always, so that the time taken says nothing
        if tenant.startswith("_") or store.get_tenant(tenant) is None:
            return
        if store.count_accounts(tenant, "pending") >= self.sec.max_pending_signups:
            self.ctx.audit.record(tenant, "system", "account.request_dropped", username, {"ip": ip, "why": "queue full"})
            return
        taken = store.find_user(tenant, username) is not None or store.email_in_use(tenant, email)
        if not taken:
            try:
                store.create_user(tenant_id=tenant, username=username, email=email, password_hash=hashed, roles=[],
                                  status="pending")
            except IntegrityError:
                taken = True
        self.ctx.audit.record(tenant, "system", "account.request_ignored" if taken else "account.requested", username,
                              {"ip": ip, **({"why": "username or e-mail already in use"} if taken else {})})

    def pending(self, tenant: str) -> list[dict[str, Any]]:
        self.purge()
        rows = self.ctx.store.list_users(tenant, "pending")
        return [{k: u[k] for k in ("id", "username", "email", "created_at")}
                for u in sorted(rows, key=lambda u: u["created_at"])]

    def _get(self, tenant: str, user_id: str) -> dict[str, Any]:
        u = self.ctx.store.get_user(user_id)
        if u is None or u["tenant_id"] != tenant or u["status"] != "pending":
            raise KeyError(user_id)
        return u

    def approve(self, tenant: str, actor: str, user_id: str, roles: list[str], *, platform: bool) -> dict[str, Any]:
        u = self._get(tenant, user_id)
        roles = self.check_roles(tenant, roles, platform=platform)
        if not self.ctx.store.approve_signup(tenant, user_id, roles):
            raise KeyError(user_id)
        self.ctx.audit.record(tenant, actor, "account.approved", u["username"], {"roles": roles})
        return {"id": user_id, "username": u["username"], "roles": roles}

    def reject(self, tenant: str, actor: str, user_id: str) -> None:
        u = self._get(tenant, user_id)
        if not self.ctx.store.delete_signup(tenant, user_id):
            raise KeyError(user_id)
        self.ctx.audit.record(tenant, actor, "account.rejected", u["username"], {})

    # ------------------------------------------------------------ accounts made by administrators
    def check_roles(self, tenant: str, roles: list[str], *, platform: bool) -> list[str]:
        """The roles a person may get from this administrator (``platform``: a platform administrator)."""
        if not roles:
            raise SignupError("choose a role")
        out = rbac.validate_roles(roles, self.ctx, tenant)
        for r in out:
            if r in rbac.ROLE_DEFS and not rbac.ROLE_DEFS[r].people:
                raise SignupError(f"'{rbac.ROLE_DEFS[r].label}' is for API tokens, not for people")
        if "platform_admin" in out and not platform:
            raise PermissionError("only platform administrators give the platform administrator role")
        return out

    def _temporary(self, username: str, password: str | None) -> tuple[str, dict[str, Any]]:
        if password is None:
            password = passwords.temporary_password(username=username, min_length=self.sec.password_min_length)
        elif problems := passwords.policy_problems(password, username=username,
                                                   min_length=self.sec.password_min_length):
            raise SignupError("the password " + "; ".join(problems))
        until = to_iso(utcnow() + timedelta(days=self.sec.temp_password_days))
        return password, {"password_hash": passwords.hash_password(password), "temp_password_until": until}

    def create(self, tenant: str, actor: str, username: str, email: str | None, roles: list[str], *,
               password: str | None = None, platform: bool = False) -> dict[str, Any]:
        """Returns the temporary password, which is not stored anywhere and cannot be shown again."""
        check_username(username)
        if email:
            check_email(email)
        roles = self.check_roles(tenant, roles, platform=platform)
        other = self.ctx.store.find_user(tenant, username)
        if other:
            raise TakenError("this username exists already" if other["status"] == "active" else "someone asked for an "
                             "account with this username: approve or reject that request first")
        if email and self.ctx.store.email_in_use(tenant, email):
            raise TakenError("another account uses this e-mail address")
        password, values = self._temporary(username, password)
        try:
            u = self.ctx.store.create_user(tenant_id=tenant, username=username, email=email or None, roles=roles, **values)
        except IntegrityError as exc:
            raise TakenError("this username exists already") from exc
        self.ctx.audit.record(tenant, actor, "user.created", username, {"roles": roles})
        return {"id": u["id"], "username": username, "roles": roles, "temporary_password": password,
                "valid_until": values["temp_password_until"]}

    def reset(self, tenant: str, actor: str, user: dict[str, Any], *, password: bool, mfa: bool) -> dict[str, Any]:
        """For somebody who forgot the password or lost the phone. Ends their sessions."""
        out: dict[str, Any] = {"username": user["username"]}
        upd: dict[str, Any] = {"failed_attempts": 0, "locked_until": None}
        if password:
            out["temporary_password"], values = self._temporary(user["username"], None)
            out["valid_until"] = values["temp_password_until"]
            upd |= values
        if mfa:
            upd |= {"mfa_enabled": False, "mfa_secret": None, "mfa_last_step": None}
        self.ctx.store.update_user(user["id"], **upd)
        self.ctx.store.revoke_user_sessions(user["id"])
        self.ctx.audit.record(tenant, actor, "user.reset", user["username"], {"password": password, "two_factor": mfa})
        return out

    # ------------------------------------------------------------------------------- roles
    def _role_doc(self, r: rbac.Role, used: dict[str, int]) -> dict[str, Any]:
        rules = r.rules.to_dict()
        if r.name in self.sec.require_mfa_roles:
            rules["require_mfa"] = True
        return {"name": r.name, "label": r.label, "description": r.description, "builtin": r.builtin, "people": r.people,
                "permissions": [p for p in rbac.PRIVILEGES if p in r.permissions], "rules": rules,
                "in_use": used.get(r.name, 0)}

    def roles(self, tenant: str) -> dict[str, Any]:
        """Everything the pages for users and roles need: the roles, what they can be made of, and the seats."""
        used = self.ctx.store.role_users(tenant)
        custom = [rbac.from_row(r) for r in self.ctx.store.list_custom_roles(tenant)]
        builtin = [r for r in rbac.ROLE_DEFS.values() if r.name != "platform_admin" or self.ctx.settings.mode == "multi"
                   or used.get(r.name)]
        return {"roles": [self._role_doc(r, used) for r in [*builtin, *custom]],
                "privileges": [{"name": k, "group": g, "label": text, "admin_only": k in rbac.ADMIN_ONLY,
                                "implies": rbac.IMPLIES.get(k), "with_hidden_names": k in rbac.MASKABLE}
                               for k, (g, text) in rbac.PRIVILEGES.items()],
                "severities": list(rbac.SEVERITIES), "idle_minutes_max": self.sec.idle_timeout_minutes,
                "administrators": {"max": rbac.ADMIN_SEATS, "names": sorted(
                    u["username"] for u in self.ctx.store.list_users(tenant)
                    if rbac.is_admin(u["roles"]) and not u["disabled"])}}

    def _checked_role(self, label: str, description: str, permissions: list[str], rules: dict[str, Any]
                      ) -> dict[str, Any]:
        label = " ".join(label.split())
        if not _LABEL.fullmatch(label):
            raise SignupError("the role needs a name of 2 to 60 letters, digits, spaces or simple punctuation")
        if rbac.custom_name(label) in _BUILTIN_NAMES:
            raise TakenError("there is a built-in role with this name; choose another one")
        r = rbac.Rules(**rules)
        perms = rbac.check_privileges(permissions, r)
        return {"label": label, "description": single_line(description, 300), "permissions": sorted(perms),
                "rules": r.to_dict()}

    def _same_label(self, tenant: str, label: str, but: str = "") -> bool:
        return any(r["label"].casefold() == label.casefold() and r["name"] != but
                   for r in self.ctx.store.list_custom_roles(tenant))

    def add_role(self, tenant: str, actor: str, *, label: str, description: str, permissions: list[str],
                 rules: dict[str, Any]) -> dict[str, Any]:
        doc = self._checked_role(label, description, permissions, rules)
        name = rbac.custom_name(doc["label"])
        if len(self.ctx.store.list_custom_roles(tenant)) >= self.sec.max_custom_roles:
            raise TakenError(f"an organisation can have at most {self.sec.max_custom_roles} custom roles")
        if self._same_label(tenant, doc["label"]):
            raise TakenError("there is a role with this name already")
        try:
            self.ctx.store.add_custom_role({"tenant_id": tenant, "name": name, "created_by": actor, **doc})
        except IntegrityError as exc:
            raise TakenError("there is a role with this name, or one that differs only in punctuation") from exc
        self.ctx.audit.record(tenant, actor, "role.created", name, doc)
        return self._role_doc(rbac.from_row({"name": name, **doc}), {})

    def _custom(self, tenant: str, name: str) -> dict[str, Any]:
        if name in rbac.ROLE_DEFS:
            raise SignupError("built-in roles cannot be changed; copy it into a role of your own")
        row = self.ctx.store.get_custom_role(tenant, name)
        if row is None:
            raise KeyError(name)
        return row

    def change_role(self, tenant: str, actor: str, name: str, *, label: str, description: str, permissions: list[str],
                    rules: dict[str, Any]) -> dict[str, Any]:
        old = self._custom(tenant, name)
        doc = self._checked_role(label, description, permissions, rules)
        if self._same_label(tenant, doc["label"], but=name):
            raise TakenError("there is a role with this name already")
        if not self.ctx.store.update_custom_role(tenant, name, **doc):
            raise KeyError(name)
        self.ctx.audit.record(tenant, actor, "role.changed", name,
                              {"before": {k: old[k] for k in doc}, "after": doc})
        return self._role_doc(rbac.from_row({"name": name, **doc}), self.ctx.store.role_users(tenant))

    def delete_role(self, tenant: str, actor: str, name: str) -> None:
        old = self._custom(tenant, name)
        if n := self.ctx.store.role_users(tenant).get(name):
            raise TakenError(f"{n} account{'s have' if n > 1 else ' or token has'} this role; give them another role "
                             "first")
        self.ctx.store.delete_custom_role(tenant, name)
        self.ctx.audit.record(tenant, actor, "role.deleted", name,
                              {"before": {k: old[k] for k in ("label", "permissions", "rules")}})

    def assignees(self, tenant: str) -> list[dict[str, Any]]:
        """Who incidents can be passed to: active accounts that can work on them."""
        out = []
        for u in self.ctx.store.list_users(tenant):
            if not u["disabled"] and rbac.access_for(self.ctx, tenant, u["roles"]).can("incidents:triage"):
                out.append({"username": u["username"], "roles": self.labels(tenant, u["roles"])})
        return sorted(out, key=lambda u: u["username"].casefold())

    def labels(self, tenant: str, roles: list[str]) -> list[str]:
        found = (rbac.get_role(self.ctx, tenant, r) for r in roles)
        return [r.label for r in found if r]


__all__ = ["Accounts", "AdminLimitError", "SignupClosed", "SignupError", "TakenError", "USERNAME"]
