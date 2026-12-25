"""Field masking and pseudonymisation per tenant policy and viewer role (NFR-9)."""
from __future__ import annotations

import copy
import re
import time
from typing import Any, Iterable, Literal

from pydantic import BaseModel, Field

from ..schema.event import get, set_path
from ..util.net import parse_ip
from .crypto import KeyManager
from .sanitize import redact_secrets

USER_PATHS = ("user.name", "user.target.name", "user.effective.name", "user.email", "user.id",
              "source.user.name", "destination.user.name", "ala.cloud_identity")
IP_PATHS = ("source.ip", "destination.ip", "client.ip", "server.ip", "host.ip")
TEXT_PATHS = ("process.command_line", "process.parent.command_line", "message")


class MaskingPolicy(BaseModel):
    mode: Literal["none", "pseudonymize", "mask"] = "pseudonymize"
    mask_users: bool = True
    mask_ips: bool = True
    drop_raw: bool = True
    redact_command_secrets: bool = True
    extra_paths: list[str] = Field(default_factory=list)


def mask_ip(value: str) -> str:
    ip = parse_ip(value)
    if ip is None:
        return "***"
    if ip.version == 4:
        a, b, _, _ = str(ip).split(".")
        return f"{a}.{b}.x.x"
    return str(ip).split(":")[0] + ":****"


def _mask_value(kind: str, value: Any, policy: MaskingPolicy, keys: KeyManager, tenant: str) -> Any:
    if value is None or value == "":
        return value
    if isinstance(value, list):
        return [_mask_value(kind, v, policy, keys, tenant) for v in value]
    if policy.mode == "pseudonymize":
        return keys.pseudonymize(tenant, kind, value)
    if kind == "ip":
        return mask_ip(str(value))
    s = str(value)
    return (s[0] + "***") if s else s


def mask_document(doc: dict, *, policy: MaskingPolicy, keys: KeyManager, tenant: str) -> dict:
    """Return a masked deep copy of an ECS event, alert or evidence summary."""
    if policy.mode == "none":
        out = copy.deepcopy(doc)
        if policy.redact_command_secrets:
            for p in TEXT_PATHS:
                v = get(out, p)
                if isinstance(v, str):
                    set_path(out, p, redact_secrets(v))
        return out
    out = copy.deepcopy(doc)
    if policy.mask_users:
        for p in USER_PATHS + tuple(policy.extra_paths):
            v = get(out, p)
            if v is not None:
                set_path(out, p, _mask_value("user", v, policy, keys, tenant))
        rel = get(out, "related.user")
        if rel:
            set_path(out, "related.user", _mask_value("user", rel, policy, keys, tenant))
        if "user" in out and isinstance(out["user"], str):
            out["user"] = _mask_value("user", out["user"], policy, keys, tenant)
    if policy.mask_ips:
        for p in IP_PATHS:
            v = get(out, p)
            if v is not None:
                set_path(out, p, _mask_value("ip", v, policy, keys, tenant))
        rel = get(out, "related.ip")
        if rel:
            set_path(out, "related.ip", _mask_value("ip", rel, policy, keys, tenant))
        for flat in ("src_ip", "dst_ip"):
            if flat in out and out[flat]:
                out[flat] = _mask_value("ip", out[flat], policy, keys, tenant)
    if policy.drop_raw:
        if isinstance(out.get("event"), dict):
            out["event"].pop("original", None)
        out.pop("message", None)
        out.pop("raw_event_id", None)           # a source's own id may be built from a user name
        if isinstance(out.get("ala"), dict):
            out["ala"].pop("native", None)
    if policy.redact_command_secrets:
        for p in TEXT_PATHS + ("command_line",):
            v = get(out, p)
            if isinstance(v, str):
                set_path(out, p, redact_secrets(v))
    return out


# ----------------------------------------------------------------- whole responses
# ALA's own operators stay readable: a change or audit record must say who did it.
_OPERATOR_KEYS = frozenset((
    "username", "actor", "assignee", "created_by", "updated_by", "approved_by", "attested_by", "exported_by",
    "sent_by", "by", "done_by", "declared_by"))
# Fixed vocabulary, identifiers and signatures: scanning them could only break them.
_FIXED_KEYS = frozenset((
    "id", "tenant_id", "signature", "sha256", "before_sha256", "after_sha256", "hash", "prev_hash", "status",
    "severity", "kind", "type", "entity_type", "level", "mode", "origin", "relation", "technique", "techniques",
    "tactics", "roles", "rule_id", "change_id", "suggestion_id", "incident_id", "detection_id", "public_key_pem"))
_ENTITY_KEYS = frozenset(("key", "src", "dst", "entity", "center", "attack_paths"))      # hold "user:NAME" / "ip:ADDR"
_USER_KEYS = frozenset(("user", "users", "cloud_identity", *USER_PATHS))
_PERSON = ("user", "cloud_identity")       # an ARN or OCID names a person too, and gets the pseudonym of a user
_KEYED = ("user:", "ip:", "cloud_identity:")
# Shared accounts and everyday words, not personal data. They get a pseudonym in every field that names a user, but
# are left alone in prose: "AWS root account login" or "admin ports" must keep their meaning for an auditor, and a
# login attempt as "the" must not blank out every sentence.
_GENERIC_NAMES = frozenset("""
    root admin administrator system guest user users test nobody daemon service local network operator default backup
    deploy the and for with from was were are has had not this that then than when who why how all any new old see seen
    host file data log logs login logon account accounts alert alerts rule rules open closed high medium low critical
    true false none null unknown change changes incident detection failed success""".split())
_PSEUDONYM = r"(?:user|ip)_[0-9a-f]{16}(?![0-9A-Za-z_])"
_ALREADY = re.compile(rf"(?:{_PSEUDONYM}|\*\*\*|\d{{1,3}}\.\d{{1,3}}\.x\.x|[0-9a-f]*:\*{{4}}|[^*]\*\*\*)$")
_V4 = r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)"
_V6 = r"(?<![\w:.])(?=[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:)[0-9A-Fa-f:]+(?:\d{1,3}(?:\.\d{1,3}){3})?(?![\w:])"
IP_IN_TEXT = re.compile(rf"{_V4}|{_V6}")
_INNER_V4 = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)")
_TOKEN = r"[\w][\w.$@\\-]*"
_TOKEN_RE = re.compile(_TOKEN)
_SPLIT = re.compile(r"([\\@])")
_TYPED_USER = re.compile(r"\b(?:user|cloud_identity):(\"[^\"\n]+\"|[^\s,;)\]}\"'<>]+)", re.IGNORECASE)


def _strings(d: Any) -> Iterable[str]:
    if isinstance(d, str):
        yield d
    elif isinstance(d, dict):
        for v in d.values():
            yield from _strings(v)
    elif isinstance(d, (list, tuple)):
        for v in d:
            yield from _strings(v)


class KnownUsers(frozenset):  # type: ignore[type-arg]
    """A tenant's user names, casefolded. Names that are not one word ("Bob Smith") are listed apart: they need a
    substring search instead of a word lookup."""

    odd: tuple[str, ...]

    def __new__(cls, names: Iterable[str] = ()) -> "KnownUsers":
        self = super().__new__(cls, (n.casefold() for n in names))
        self.odd = tuple(n for n in self if len(n) > 2 and not _TOKEN_RE.fullmatch(n))
        return self


class Redactor:
    """Masks users and IP addresses everywhere in a response: named fields, graph keys and free text.

    `mask_document` knows the fields of an event. A response also carries names in titles, explanations, reasons and
    answers, so this collects the identities a document names (plus `known`, the tenant's users) and replaces them
    wherever they occur. It is idempotent, and one identity always gets the same pseudonym.

    A name that ALA never saw as a user, typed into a free-text note, cannot be recognised."""

    def __init__(self, policy: MaskingPolicy, keys: KeyManager, tenant: str, known: Iterable[str] = ()) -> None:
        self.policy, self.keys, self.tenant = policy, keys, tenant
        self.known = known if isinstance(known, KnownUsers) else KnownUsers(known)

    # -- values
    def value(self, kind: str, v: Any) -> Any:
        if isinstance(v, (list, tuple)):
            return [self.value(kind, x) for x in v]
        if v is None or v == "" or isinstance(v, (dict, bool)) or _ALREADY.match(str(v)):
            return v
        if not (self.policy.mask_ips if kind == "ip" else self.policy.mask_users):
            return v
        return _mask_value(kind, v, self.policy, self.keys, self.tenant)

    def key(self, key: str) -> str:
        """"user:NAME" keeps a pseudonym in every mode, so that graph nodes stay distinct and can be resolved."""
        kind, sep, v = key.partition(":")
        on = self.policy.mask_users if kind in _PERSON else self.policy.mask_ips if kind == "ip" else False
        if not sep or not on or not v or _ALREADY.match(v):
            return key
        return f"{kind}:{self.keys.pseudonymize(self.tenant, 'user' if kind in _PERSON else kind, v)}"

    # -- documents
    def redact(self, doc: Any, *hints: Any) -> Any:
        """A masked copy of `doc`. `hints` are related documents whose identities must also be masked in it."""
        if self.policy.mode == "none":
            return doc
        local: set[str] = set()
        for d in (doc, *hints):
            self._collect(d, None, local)
        if self.known.odd:
            text = "\n".join(_strings(doc)).casefold()
            local.update(n for n in self.known.odd if n in text)
        scan = self._scanner(local)
        return self._walk(doc, None, scan)

    def _add(self, names: Any, local: set[str]) -> None:
        for n in names if isinstance(names, (list, tuple)) else [names]:
            if isinstance(n, str) and len(n) > 1 and not _ALREADY.match(n) and not (n.isdigit() and len(n) < 4):
                local.add(n.casefold())

    def _collect(self, d: Any, key: str | None, local: set[str]) -> None:
        if isinstance(d, dict):
            for kind_key, value_key in (("entity_type", "entity_value"), ("type", "value")):
                if d.get(kind_key) in _PERSON:
                    self._add(d.get(value_key), local)
            for k, v in d.items():
                if k in _USER_KEYS:
                    self._add(v, local)
                    if isinstance(v, dict):
                        for sub in (v, v.get("target"), v.get("effective")):
                            if isinstance(sub, dict):
                                self._add([sub.get("name"), sub.get("email"), sub.get("full_name")], local)
                self._collect(v, k, local)
        elif isinstance(d, (list, tuple)):
            for v in d:
                self._collect(v, key, local)
        elif isinstance(d, str) and key in _ENTITY_KEYS and d.startswith(("user:", "cloud_identity:")):
            self._add(d.partition(":")[2], local)

    def _scanner(self, local: set[str]) -> Any:
        names = local if self.policy.mask_users else set()
        known = self.known if self.policy.mask_users else frozenset()
        odd = sorted((re.escape(n) for n in names if not _TOKEN_RE.fullmatch(n)), key=len, reverse=True)
        parts = [rf"(?P<done>\b{_PSEUDONYM})",
                 r"(?P<typed>\b(?:user|ip|cloud_identity):(?:\"[^\"\n]+\"|[^\s,;)\]}\"'<>]+))"]
        if odd:
            parts.append(rf"(?P<odd>(?<!\w)(?:{'|'.join(odd)})(?!\w))")
        parts += [rf"(?P<v4>{_V4})", rf"(?P<v6>{_V6})", rf"(?P<token>{_TOKEN})"]
        rx = re.compile("|".join(parts), re.IGNORECASE)

        def is_user(word: str) -> bool:
            w = word.casefold()
            return w not in _GENERIC_NAMES and (w in names or (len(w) > 2 and w in known))

        def ip(text: str) -> str:
            return self.value("ip", text) if parse_ip(text) is not None else text

        def token(t: str) -> str:
            if is_user(t):
                return self.value("user", t)
            core = t.rstrip(".-")
            tail = t[len(core):]
            if tail and is_user(core):
                return self.value("user", core) + tail
            if "\\" in core or "@" in core:                    # DOMAIN\\name, name@domain
                core = "".join(self.value("user", x) if is_user(x) else x for x in _SPLIT.split(core))
            return _INNER_V4.sub(lambda m: ip(m.group(0)), core) + tail

        def one(m: re.Match[str]) -> str:
            kind, text = m.lastgroup, m.group(0)
            if kind == "typed":
                k, _, v = text.partition(":")
                bare = v.strip('"').rstrip(".:")
                if k.lower() == "ip" and parse_ip(bare) is None:
                    return text
                return self.key(f"{k.lower()}:{bare}") + ("." if v.endswith(".") else "")
            if kind == "odd":
                return self.value("user", text)
            if kind in ("v4", "v6"):
                return ip(text)
            return token(text) if kind == "token" else text

        return lambda s: rx.sub(one, s)

    def _walk(self, d: Any, key: str | None, scan: Any) -> Any:
        if isinstance(d, dict):
            out: dict[Any, Any] = {}
            for k, v in d.items():
                if k == "pivots":                                     # ready-made queries on the real values
                    continue
                nk = self.key(k) if isinstance(k, str) and k.startswith(_KEYED) else k
                if isinstance(k, str) and nk == k and self.policy.mask_ips and parse_ip(k) is not None:
                    nk = self.value("ip", k)
                if k in _USER_KEYS and isinstance(v, dict):
                    v = {a: (self.value("user", b) if a in ("name", "id", "email", "full_name")
                             else {**b, **{x: self.value("user", b[x]) for x in ("name", "id", "email") if x in b}}
                             if a in ("target", "effective") and isinstance(b, dict) else b) for a, b in v.items()}
                elif k in _USER_KEYS and all(isinstance(x, str) for x in (v if isinstance(v, list) else [v])):
                    v = self.value("user", v)
                out[nk] = self._walk(v, k, scan)
            for kind_key, value_key in (("entity_type", "entity_value"), ("type", "value")):
                if d.get(kind_key) in ("ip", *_PERSON) and isinstance(d.get(value_key), str):
                    out[value_key] = self.value("ip" if d[kind_key] == "ip" else "user", d[value_key])
            if d.get("distinct_field") in USER_PATHS:
                out["distinct_values_sample"] = self.value("user", d.get("distinct_values_sample"))
            return out
        if isinstance(d, (list, tuple)):
            return [self._walk(v, key, scan) for v in d]
        if not isinstance(d, str) or key in _OPERATOR_KEYS or not d:
            return d
        if key in _ENTITY_KEYS and d.startswith(_KEYED):
            return self.key(d)
        return d if key in _FIXED_KEYS else scan(d)

    # -- prompts
    def find_users(self, text: str) -> dict[str, str]:
        """The user names in a text, as written there: {"Alice": "user"}, ready for llm.guard.Masker."""
        found = {m.group(1).strip('"').rstrip(".:"): "user" for m in _TYPED_USER.finditer(text)}
        for m in _TOKEN_RE.finditer(text):
            core = m.group(0).rstrip(".-")
            for part in (m.group(0), core, *_SPLIT.split(core)):
                w = part.casefold()
                if len(w) > 2 and w in self.known and w not in _GENERIC_NAMES:
                    found[part] = "user"
        for n in self.known.odd:
            for m in re.finditer(re.escape(n), text, re.IGNORECASE):
                found[m.group(0)] = "user"
        return found

    # -- input
    def resolve(self, key: str, candidates: Iterable[str]) -> str:
        """The real graph key behind a masked one, so a masked user can still open the node they clicked."""
        kind, _, v = key.partition(":")
        if not re.fullmatch(_PSEUDONYM, v):
            return key
        return next((c for c in candidates if self.key(c) == f"{kind}:{v}"), key)


_KNOWN_TTL_S = 30.0


def redactor_for(ctx: Any, tenant: str) -> Redactor:
    """The redactor for a tenant's masking policy, with the tenant's user names (cached for 30 s)."""
    policy = MaskingPolicy(**((ctx.tenant_settings(tenant) or {}).get("masking") or {}))
    cache = ctx.__dict__.setdefault("_known_users", {})
    at, names = cache.get(tenant, (0.0, KnownUsers()))
    if policy.mode != "none" and (not at or time.monotonic() - at > _KNOWN_TTL_S):
        names = KnownUsers(ctx.store.user_identities(tenant))
        cache[tenant] = (time.monotonic(), names)
    return Redactor(policy, ctx.keys, tenant, names)
