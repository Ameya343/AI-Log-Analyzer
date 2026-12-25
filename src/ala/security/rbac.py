"""Role-based access control (FR-ADM): privileges, rules, built-in roles and custom roles.

* A **privilege** ("incidents:triage") allows a kind of request. Every API route needs exactly one.
* A **role** is a set of privileges plus **rules** that limit how they are used: the highest severity the role may
  close, how long it may suppress alerts, whether it sees real names, whether it needs two-factor sign-in, and how
  soon an idle session ends.
* **Built-in roles** are the ones in ``ROLE_DEFS``. They cannot be edited, so their meaning is the same everywhere.
* **Custom roles** belong to one organisation and are made by its administrators from the same privileges.

Creating users and roles is reserved for administrators: no custom role and no API token can hold those privileges
(``ADMIN_ONLY``), and an organisation has at most ``ADMIN_SEATS`` administrators (enforced by the database, see
``store.db.admin_seats``).
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, replace
from typing import Any, Iterable

ADMIN_SEATS = 2
ADMIN_ROLES = frozenset({"admin", "platform_admin"})
SEVERITIES = ("low", "medium", "high", "critical")

# privilege -> (group, what it allows), in the order people read them
PRIVILEGES: dict[str, tuple[str, str]] = {
    "alerts:read": ("Alerts and incidents", "See detections and suppressions"),
    "alerts:triage": ("Alerts and incidents", "Give verdicts on detections"),
    "incidents:read": ("Alerts and incidents", "See incidents"),
    "incidents:triage": ("Alerts and incidents", "Work on incidents: assign, give verdicts, close, reopen"),
    "incidents:breach": ("Alerts and incidents", "Declare a breach and complete its notification tasks"),
    "suppressions:write": ("Alerts and incidents", "Suppress alerts for a limited time"),
    "events:read_raw": ("Investigation", "Search events, read original log lines, use Wireshark filters"),
    "graph:read": ("Investigation", "See the environment and attack graphs"),
    "assistant:use": ("Investigation", "Ask the orchestrator (built-in answers)"),
    "llm:use": ("Investigation", "Use the connected AI model"),
    "changes:read": ("Investigation", "See change history, and undo changes the role could make itself"),
    "attack:read": ("Detection content", "See MITRE ATT&CK coverage"),
    "rules:read": ("Detection content", "See detection rules and attack patterns"),
    "rules:write": ("Detection content", "Create, change and switch off detection rules"),
    "models:read": ("Detection content", "See machine-learning models"),
    "models:approve": ("Detection content", "Approve machine-learning models"),
    "attack:update": ("Detection content", "Import a new MITRE ATT&CK release"),
    "health:read": ("Platform", "See pipeline health and endpoint agents"),
    "connectors:read": ("Platform", "See integrations"),
    "connectors:write": ("Platform", "Connect SIEMs, AI models and webhooks"),
    "siem:deploy": ("Platform", "Create ALA's dashboards and alert rules in a connected SIEM"),
    "settings:write": ("Platform", "Change organisation settings and see notifications"),
    "metrics:read": ("Platform", "Read performance metrics"),
    "ingest:write": ("Platform", "Send logs to ALA"),
    "compliance:read": ("Compliance", "Create and read compliance reports"),
    "audit:read": ("Compliance", "Read and verify the audit trail"),
    "reports:attest": ("Compliance", "Sign off compliance reports"),
    "users:read": ("Administration", "See user accounts and roles"),
    "users:write": ("Administration", "Create and manage users and API tokens"),
    "roles:write": ("Administration", "Create and change roles"),
    "tenants:read": ("Administration", "See all organisations on this server"),
    "tenants:write": ("Administration", "Create organisations"),
}
ADMIN_ONLY = frozenset({"users:write", "roles:write", "tenants:read", "tenants:write"})
# a privilege is useless, or misleading, without the one that shows the same data
IMPLIES = {
    "alerts:triage": "alerts:read", "incidents:triage": "incidents:read", "incidents:breach": "incidents:read",
    "suppressions:write": "alerts:read", "rules:write": "rules:read", "models:approve": "models:read",
    "connectors:write": "connectors:read", "reports:attest": "compliance:read", "llm:use": "assistant:use",
    "attack:update": "attack:read", "siem:deploy": "connectors:read",
}


@dataclass(frozen=True)
class Rules:
    max_severity: str = "critical"      # highest severity the role may close, mark harmless or roll back to that
    max_suppress_days: int = 30
    mask_identities: bool = False       # sees pseudonyms instead of user names and IP addresses
    require_mfa: bool = False           # needs two-factor sign-in (built-in roles: security.require_mfa_roles)
    idle_minutes: int | None = None     # ends an idle session sooner than the server setting

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Role:
    name: str
    label: str
    description: str
    permissions: frozenset[str]
    rules: Rules = Rules()
    builtin: bool = True
    people: bool = True                 # False: for API tokens only


_VIEW = frozenset({"alerts:read", "incidents:read", "graph:read", "rules:read", "attack:read", "health:read",
                   "assistant:use"})
_L1 = _VIEW | {"alerts:triage", "incidents:triage", "llm:use", "changes:read"}
_L2 = _L1 | {"events:read_raw", "suppressions:write", "models:read"}
_L3 = _L2 | {"rules:write", "incidents:breach", "connectors:read", "siem:deploy"}
_AUDITOR = frozenset({"alerts:read", "incidents:read", "rules:read", "models:read", "users:read", "compliance:read",
                      "audit:read", "reports:attest", "health:read", "attack:read", "assistant:use", "changes:read"})
# what a role that sees pseudonyms may hold: views that pass through the redactor, nothing with original log lines
MASKABLE = _VIEW | _AUDITOR

ROLE_DEFS: dict[str, Role] = {r.name: r for r in (
    Role("admin", "Administrator", "Runs ALA for the organisation: users, roles, integrations, settings and everything "
         "analysts can do. At most two people.",
         frozenset(PRIVILEGES) - {"tenants:read", "tenants:write"}, Rules(max_suppress_days=365)),
    Role("incident_responder", "Incident Responder", "Leads the response: works on incidents of any severity, declares "
         "breaches and completes the notification tasks.",
         _L2 | {"incidents:breach", "compliance:read"}, Rules(max_suppress_days=14)),
    Role("soc_l1", "SOC Analyst L1", "First look at new alerts: sorts, comments and passes on.",
         _L1, Rules(max_severity="medium", max_suppress_days=0)),
    Role("soc_l2", "SOC Analyst L2", "Investigates what L1 passes on, with access to original log lines.",
         _L2, Rules(max_severity="high", max_suppress_days=7)),
    Role("soc_l3", "SOC Analyst L3", "Senior analyst: any severity, breach declaration and detection rules.",
         _L3, Rules(max_suppress_days=30)),
    Role("threat_hunter", "Threat Hunter", "Searches all events and relationships for hidden attackers. Changes "
         "nothing.", _VIEW | {"events:read_raw", "llm:use", "models:read", "changes:read"}, Rules(max_suppress_days=0)),
    Role("detection_engineer", "Detection Engineer", "Writes and tunes detection rules, approves models and handles "
         "false alarms.", _VIEW | {"events:read_raw", "llm:use", "rules:write", "models:read", "models:approve",
                                   "suppressions:write", "connectors:read", "siem:deploy", "changes:read"},
         Rules(max_suppress_days=30)),
    Role("soc_manager", "SOC Manager", "Oversees the team: every incident, compliance reports, audit trail and the "
         "list of users.", _L1 | {"incidents:breach", "models:read", "connectors:read", "compliance:read",
                                  "audit:read", "reports:attest", "users:read"},
         Rules(max_suppress_days=0)),
    Role("analyst", "Security Analyst", "One analyst role for small teams without levels: investigates and closes "
         "incidents of any severity.", _L2 | {"incidents:breach"}, Rules(max_suppress_days=30)),
    Role("auditor", "Auditor", "Reads reports, the audit trail and evidence with pseudonyms, and signs off reports.",
         _AUDITOR, Rules(max_suppress_days=0, mask_identities=True)),
    Role("read_only", "Viewer", "Sees incidents and dashboards with pseudonyms. Changes nothing.",
         _VIEW, Rules(max_suppress_days=0, mask_identities=True)),
    Role("platform_admin", "Platform Administrator", "Runs a server shared by several organisations: creates them and "
         "their first administrator.",
         frozenset({"alerts:read", "incidents:read", "rules:read", "models:read", "connectors:read", "users:read",
                    "users:write", "roles:write", "compliance:read", "audit:read", "tenants:read", "tenants:write",
                    "health:read", "metrics:read", "attack:read", "attack:update", "assistant:use", "changes:read"})),
    Role("ingest", "Log shipper", "For API tokens of agents and collectors: may only send logs.",
         frozenset({"ingest:write"}), people=False),
    Role("monitoring", "Monitoring", "For API tokens of monitoring tools: metrics and health only.",
         frozenset({"metrics:read", "health:read"}), people=False),
)}
ROLES = tuple(ROLE_DEFS)
PERMISSIONS: dict[str, set[str]] = {p: {r.name for r in ROLE_DEFS.values() if p in r.permissions} for p in PRIVILEGES}


# ------------------------------------------------------------------- what somebody may do right now
@dataclass(frozen=True)
class Access:
    """The combined result of somebody's roles. More roles add privileges; protective rules apply if any role has
    them, except that names are hidden only when every role hides them."""
    permissions: frozenset[str] = frozenset()
    rules: Rules = Rules(max_severity="low", max_suppress_days=0)

    def can(self, permission: str) -> bool:
        return permission in self.permissions


def combine(roles: Iterable[Role]) -> Access:
    rs = list(roles)
    if not rs:
        return Access()
    triage = [r for r in rs if r.permissions & {"incidents:triage", "alerts:triage"}]
    suppress = [r for r in rs if "suppressions:write" in r.permissions]
    idle = [r.rules.idle_minutes for r in rs if r.rules.idle_minutes]
    return Access(frozenset().union(*(r.permissions for r in rs)), Rules(
        max_severity=max((r.rules.max_severity for r in triage), key=SEVERITIES.index, default="low"),
        max_suppress_days=max((r.rules.max_suppress_days for r in suppress), default=0),
        mask_identities=all(r.rules.mask_identities for r in rs),
        require_mfa=any(r.rules.require_mfa for r in rs),
        idle_minutes=min(idle) if idle else None))


def access_for(ctx: Any, tenant: str, roles: Iterable[str], *, acting: bool = False, token: bool = False) -> Access:
    """Looked up on every request, so a changed or deleted role takes effect at once. Unknown roles give nothing."""
    names = list(roles)
    if acting and "platform_admin" in names:
        names.append("admin")                   # platform operators administer the organisation they act on (audited)
    found = [role for n in dict.fromkeys(names) if (role := get_role(ctx, tenant, n)) is not None]
    a = combine(found)
    if any(n in ctx.settings.security.require_mfa_roles for n in names) and not a.rules.require_mfa:
        a = replace(a, rules=replace(a.rules, require_mfa=True))
    return replace(a, permissions=a.permissions - ADMIN_ONLY) if token else a


def get_role(ctx: Any, tenant: str, name: str) -> Role | None:
    if name in ROLE_DEFS:
        return ROLE_DEFS[name]
    row = ctx.store.get_custom_role(tenant, name) if is_custom(name) else None
    return from_row(row) if row else None


def from_row(row: dict[str, Any]) -> Role:
    """Reads a stored custom role defensively: whatever the database says, reserved privileges are not granted."""
    perms = frozenset(p for p in row["permissions"] or () if p in PRIVILEGES) - ADMIN_ONLY
    known = {k: v for k, v in (row["rules"] or {}).items() if k in Rules.__dataclass_fields__}
    rules = Rules(**known)
    if rules.max_severity not in SEVERITIES:
        rules = replace(rules, max_severity="low")
    if rules.mask_identities:
        perms &= MASKABLE
    return Role(row["name"], row["label"], row["description"] or "", perms, rules, builtin=False)


# ------------------------------------------------------------------- making custom roles
CUSTOM_PREFIX = "custom_"


def is_custom(name: str) -> bool:
    return bool(re.fullmatch(CUSTOM_PREFIX + r"[a-z0-9_]{1,48}", name or ""))


def custom_name(label: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")[:40].strip("_")
    return CUSTOM_PREFIX + (slug or "role")


def check_privileges(permissions: Iterable[str], rules: Rules) -> frozenset[str]:
    """Validates the privileges of a custom role and adds the ones they depend on."""
    perms = set(permissions)
    if unknown := perms - set(PRIVILEGES):
        raise ValueError(f"unknown privilege: {sorted(unknown)[0]}")
    if reserved := perms & ADMIN_ONLY:
        raise ValueError(f"only administrators can have '{PRIVILEGES[sorted(reserved)[0]][1]}'; "
                         "a custom role cannot include it")
    if not perms:
        raise ValueError("choose at least one privilege")
    perms |= {IMPLIES[p] for p in perms if p in IMPLIES}
    if rules.mask_identities and (bad := perms - MASKABLE):
        raise ValueError(f"a role that hides names cannot have '{PRIVILEGES[sorted(bad)[0]][1]}', because that would "
                         "show or need the real ones")
    return frozenset(perms)


# ------------------------------------------------------------------- helpers for built-in roles
def has_permission(roles: Iterable[str], permission: str) -> bool:
    """For built-in roles only. Requests use ``Principal.can``, which also knows custom roles."""
    allowed = PERMISSIONS.get(permission)
    if allowed is None:
        return False  # unknown permission: deny by default
    return any(r in allowed for r in roles)


def validate_roles(roles: Iterable[str], ctx: Any = None, tenant: str | None = None) -> list[str]:
    out = []
    for r in roles:
        if r not in ROLE_DEFS and (ctx is None or get_role(ctx, tenant or "", r) is None):
            raise ValueError(f"unknown role: {r}")
        out.append(r)
    return sorted(set(out))


def needs_masking(roles: Iterable[str]) -> bool:
    known = [ROLE_DEFS[r] for r in set(roles) if r in ROLE_DEFS]
    return bool(known) and all(r.rules.mask_identities for r in known)


def is_admin(roles: Iterable[str]) -> bool:
    return bool(ADMIN_ROLES & set(roles))
