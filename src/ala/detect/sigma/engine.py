"""Rule dispatch by logsource and conversion of matches into explained RuleHits."""
from __future__ import annotations

from functools import lru_cache
from typing import Any, Iterable

from ...schema.event import event_id, get
from ...schema.models import RuleHit
from .correlation import CorrelationEngine
from .pack import credit
from .prefilter import RuleIndex
from .rule import MAX_FIELD_LEN, SigmaCorrelation, SigmaRule

INDEX_FROM = 24          # with fewer rules, testing them all is faster than building the text index
LINUX_AUTH_SERVICES = {"sshd", "sshd-session", "sudo", "su", "login", "useradd", "usermod", "passwd", "groupadd",
                       "userdel", "gpasswd", "chpasswd", "adduser", "groupmod", "auth"}
CATEGORY_PARENTS = {
    "registry_add": ("registry_event",), "registry_set": ("registry_event",), "registry_delete": ("registry_event",),
    "registry_rename": ("registry_event",), "http": ("webserver", "proxy"), "cloud_audit": ("application",),
    "file_change": ("file_event",), "file_delete_detected": ("file_delete",),
}
ENTITY_FIELDS = {
    "ip": ("source.ip", "IpAddress", "SourceIp", "src_ip", "ipAddress", "sourceIPAddress", "callerIpAddress",
           "id.orig_h", "c-ip"),
    "user": ("user.name", "TargetUserName", "User", "SubjectUserName", "userPrincipalName", "userIdentity.arn",
             "userIdentity.userName", "AccountName"),
    "host": ("host.name", "Computer", "ComputerName", "Hostname"),
    "domain": ("dns.question.registered_domain", "QueryName", "query"),
}


def entity_type_for_field(name: str) -> str | None:
    for etype, names in ENTITY_FIELDS.items():
        if name in names:
            return etype
    return None


def _service_set(product: str, service: str) -> tuple[str, ...]:
    out = [service] if service else []
    if product == "linux":
        if service in LINUX_AUTH_SERVICES:
            out.append("auth")
        if service and service != "auditd":
            out.append("syslog")
    elif product == "m365":                    # the rules name four services for what arrives as one audit log
        out += ["audit", "exchange", "threat_management", "threat_detection"]
    return tuple(dict.fromkeys(out))


def rule_allowed(rule: SigmaRule | SigmaCorrelation, tenant: str, disabled: dict[str, set[str]] | None) -> bool:
    """Organisation-specific rules only see their own tenant's events; a tenant can switch any rule off."""
    if rule.tenants is not None and tenant not in rule.tenants:
        return False
    off = (disabled or {}).get(tenant)
    return not off or (rule.id not in off and (rule.local_id is None or rule.local_id not in off))


class SigmaEngine:
    def __init__(self, rules: list[SigmaRule], correlations: list[SigmaCorrelation] | None = None,
                 disabled: dict[str, set[str]] | None = None) -> None:
        self.disabled = disabled or {}
        self.rules = list(rules)
        self.correlations = list(correlations or [])
        self.by_id = {r.id: r for r in self.rules}
        self._index: dict[tuple[str, str, str], list[SigmaRule]] = {}
        for r in self.rules:
            ls = r.logsource
            key = (str(ls.get("product") or "*").lower(), str(ls.get("service") or "*").lower(),
                   str(ls.get("category") or "*").lower())
            self._index.setdefault(key, []).append(r)
        self.correlation = CorrelationEngine(self.correlations, self.rules,
                                             allowed=lambda c, t: rule_allowed(c, t, self.disabled))
        self._candidates = lru_cache(maxsize=2048)(self._candidates_uncached)

    def _candidates_uncached(self, product: str, service: str, category: str,
                             cloud: bool) -> tuple[tuple[SigmaRule, ...], RuleIndex | None]:
        products = (product, "*") if product else ("*",)
        services = _service_set(product, service) + ("*",)
        categories = ((category,) + CATEGORY_PARENTS.get(category, ()) if category else ()) + ("*",)
        if cloud and category != "cloud_audit":           # a service log (storage, key vault) of an action done in a cloud
            categories += ("cloud_audit",)
        out: list[SigmaRule] = []
        seen: set[str] = set()
        for p in products:
            for s in services:
                for c in categories:
                    for r in self._index.get((p, s, c), ()):
                        if r.id not in seen:
                            seen.add(r.id)
                            out.append(r)
        rules = tuple(out)
        return rules, RuleIndex(rules, MAX_FIELD_LEN) if len(rules) > INDEX_FROM else None

    def candidates(self, ev: dict) -> tuple[SigmaRule, ...]:
        """Every rule written for this kind of event."""
        return self._lookup(ev)[0]

    def _lookup(self, ev: dict) -> tuple[tuple[SigmaRule, ...], RuleIndex | None]:
        return self._candidates(str(get(ev, "ala.product") or "").lower(), str(get(ev, "ala.service") or "").lower(),
                                str(get(ev, "ala.category") or "").lower(), bool(get(ev, "ala.cloud_action")))

    def match(self, ev: dict) -> list[SigmaRule]:
        cands, index = self._lookup(ev)
        if index is not None:
            cands = index.candidates(ev)           # of thousands of rules, the few that can match
        if self.disabled or any(r.tenants is not None for r in cands):
            tenant = str(get(ev, "ala.tenant") or "default")
            return [r for r in cands if rule_allowed(r, tenant, self.disabled) and r.matches(ev)]
        return [r for r in cands if r.matches(ev)]

    @staticmethod
    def hit_for(rule: SigmaRule, ev: dict) -> RuleHit:
        conditions = rule.explain(ev)
        etype = rule.ala.get("entity")
        evalue = None
        if etype:
            evalue = _entity_value(ev, etype)
        return RuleHit(rule_id=rule.id, title=rule.title, level=rule.level, source="sigma", family=rule.family,
                       techniques=list(rule.techniques), tactics=list(rule.tactics), conditions=conditions,
                       event_ids=[event_id(ev)], entity_type=etype if evalue else None, entity_value=evalue,
                       labels=list(rule.ala.get("labels", [])), summary=rule.ala.get("summary"),
                       score=rule.ala.get("score"), generate=rule.generate, credit=credit(rule))

    def evaluate(self, ev: dict) -> list[RuleHit]:
        return [self.hit_for(r, ev) for r in self.match(ev)]

    def iter_rules(self) -> Iterable[SigmaRule]:
        return iter(self.rules)


def _entity_value(ev: dict[str, Any], etype: str) -> str | None:
    ents = get(ev, "ala.entities") or {}
    vals = ents.get(etype) or []
    if vals:
        return vals[0]
    for f in ENTITY_FIELDS.get(etype, ()):
        v = get(ev, f)
        if v:
            return str(v)
    return None
