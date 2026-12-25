"""The dashboards and alerts ALA offers, described once for every SIEM.

Everything here shows ALA's own alert documents (``output/alerts.py``), so it works the same whatever logs an
organisation has. A panel says what is counted and under which conditions; ``splunk.py`` and ``kibana.py`` turn that
into the SIEM's own objects.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

# (field, accepted values); the value "*" means "has this field at all"
Where = tuple[tuple[str, tuple[str, ...]], ...]

SEVERITIES = ("critical", "high", "medium", "low")
# status colours, the same as in ALA's own console; only ever used for severity, which is also written out
SEVERITY_COLORS = {"critical": "#dc3c3d", "high": "#e76624", "medium": "#f2a600", "low": "#7d8a9b"}
# fields that hold several values in one alert (Splunk writes them with {})
LISTS = frozenset({"threat.technique.id", "threat.technique.name", "threat.tactic.id", "threat.tactic.name",
                   "threat.technique.subtechnique.id", "threat.technique.subtechnique.name", "related.ip", "related.user",
                   "related.hosts", "ala.labels", "rule.author"})

INCIDENTS: Where = (("ala.type", ("incident",)),)
ALERTS: Where = (("ala.type", ("detection",)),)
SERIOUS: Where = (("ala.severity", ("high", "critical")),)
CLOUD: Where = (("cloud.provider", ("*",)),)


@dataclass(frozen=True)
class Panel:
    id: str
    title: str
    kind: str                       # number | time | bars | table
    where: Where
    by: str = ""                    # bars: one bar per value; time: one colour per value; number: count the values
    columns: tuple[str, ...] = ()
    size: int = 10
    width: int = 4                  # of 12

    @property
    def unit(self) -> str:
        """What one alert document stands for, and so what is counted."""
        return "incident" if ("ala.type", ("incident",)) in self.where else "detection"


@dataclass(frozen=True)
class Dashboard:
    id: str
    title: str
    description: str
    panels: tuple[Panel, ...]


@dataclass(frozen=True)
class Alert:
    id: str
    title: str
    description: str
    where: Where
    severity: str
    unit: str = "detection"


COLUMN_NAMES = {
    "ala.severity": "Severity", "ala.score": "Score", "rule.name": "What happened", "related.hosts": "Computers",
    "related.user": "Users", "related.ip": "IP addresses", "ala.incident_id": "Incident", "cloud.provider": "Cloud",
    "cloud.account.id": "Account", "cloud.service.name": "Service", "event.action": "Action",
    "threat.technique.id": "Technique", "threat.tactic.name": "Tactic", "ala.entity.value": "Concerns",
    "ala.family": "Kind of activity"}

_INCIDENT_COLUMNS = ("ala.severity", "ala.score", "rule.name", "related.hosts", "related.user", "ala.incident_id")
_IDENTITY: Where = (*ALERTS, ("threat.tactic.name", ("Credential Access", "Initial Access", "Privilege Escalation",
                                                      "Persistence")))
_ENDPOINT: Where = (*ALERTS, ("related.hosts", ("*",)))

DASHBOARDS: tuple[Dashboard, ...] = (
    Dashboard("overview", "Overview", "What needs attention now: incidents, alerts by severity, and who and what they concern.", (
        Panel("n1", "High and critical incidents", "number", INCIDENTS + SERIOUS, width=3),
        Panel("n2", "All incidents", "number", INCIDENTS, width=3),
        Panel("n3", "Critical alerts", "number", (*ALERTS, ("ala.severity", ("critical",))), width=3),
        Panel("n4", "All alerts", "number", ALERTS, width=3),
        Panel("t1", "Alerts over time, by severity", "time", ALERTS, by="ala.severity", width=8),
        Panel("b0", "Incidents by severity", "bars", INCIDENTS, by="ala.severity", size=4),
        Panel("b1", "Most frequent alerts", "bars", ALERTS, by="rule.name"),
        Panel("b2", "Computers with the most alerts", "bars", ALERTS, by="related.hosts"),
        Panel("b3", "Users with the most alerts", "bars", ALERTS, by="related.user"),
        Panel("l1", "Latest incidents", "table", INCIDENTS, columns=_INCIDENT_COLUMNS, size=25, width=12))),
    Dashboard("cloud", "Clouds and cloud services", "Alerts from AWS, Azure, Google Cloud, Microsoft 365, Okta, GitHub and the "
              "other connected clouds: which accounts, services and actions.", (
        Panel("n1", "High and critical cloud alerts", "number", ALERTS + CLOUD + SERIOUS, width=3),
        Panel("n2", "All cloud alerts", "number", ALERTS + CLOUD, width=3),
        Panel("n3", "Cloud accounts with alerts", "number", ALERTS + CLOUD, by="cloud.account.id", width=3),
        Panel("n4", "Clouds with alerts", "number", ALERTS + CLOUD, by="cloud.provider", width=3),
        Panel("t1", "Cloud alerts over time, by severity", "time", ALERTS + CLOUD, by="ala.severity", width=8),
        Panel("b1", "Alerts by cloud", "bars", ALERTS + CLOUD, by="cloud.provider"),
        Panel("b2", "Services with the most alerts", "bars", ALERTS + CLOUD, by="cloud.service.name"),
        Panel("b3", "Actions behind the alerts", "bars", ALERTS + CLOUD, by="event.action"),
        Panel("b4", "Accounts with the most alerts", "bars", ALERTS + CLOUD, by="cloud.account.id"),
        Panel("b5", "Users with the most alerts", "bars", ALERTS + CLOUD, by="related.user", width=6),
        Panel("b6", "IP addresses with the most alerts", "bars", ALERTS + CLOUD, by="related.ip", width=6),
        Panel("l1", "Latest cloud alerts", "table", ALERTS + CLOUD, size=25, width=12, columns=(
            "ala.severity", "ala.score", "rule.name", "cloud.provider", "cloud.account.id", "event.action", "related.user",
            "related.ip")))),
    Dashboard("attack", "MITRE ATT&CK", "Which attack techniques were seen, how far attacks got, and on which computers.", (
        Panel("n1", "Techniques seen", "number", ALERTS, by="threat.technique.id", width=4),
        Panel("n2", "Tactics seen", "number", ALERTS, by="threat.tactic.name", width=4),
        Panel("n3", "Incidents", "number", INCIDENTS, width=4),
        Panel("b1", "Alerts by tactic", "bars", ALERTS, by="threat.tactic.name", size=15, width=6),
        Panel("b2", "Alerts by technique", "bars", ALERTS, by="threat.technique.name", size=15, width=6),
        Panel("b3", "Alerts by sub-technique", "bars", ALERTS, by="threat.technique.subtechnique.name", width=6),
        Panel("b4", "Incidents by tactic", "bars", INCIDENTS, by="threat.tactic.name", size=15, width=6),
        Panel("l1", "Latest alerts and their techniques", "table", ALERTS, size=25, width=12, columns=(
            "ala.severity", "threat.technique.id", "threat.tactic.name", "rule.name", "related.hosts", "related.user")))),
    Dashboard("identity", "Identity and access", "Sign-ins, stolen credentials and changes to rights: the users and addresses "
              "involved.", (
        Panel("n1", "High and critical identity alerts", "number", _IDENTITY + SERIOUS, width=4),
        Panel("n2", "Users with identity alerts", "number", _IDENTITY, by="related.user", width=4),
        Panel("n3", "Addresses with identity alerts", "number", _IDENTITY, by="related.ip", width=4),
        Panel("t1", "Identity alerts over time, by severity", "time", _IDENTITY, by="ala.severity", width=12),
        Panel("b1", "Users with the most identity alerts", "bars", _IDENTITY, by="related.user"),
        Panel("b2", "IP addresses with the most identity alerts", "bars", _IDENTITY, by="related.ip"),
        Panel("b3", "Most frequent identity alerts", "bars", _IDENTITY, by="rule.name"),
        Panel("l1", "Latest identity alerts", "table", _IDENTITY, size=25, width=12, columns=(
            "ala.severity", "ala.score", "rule.name", "related.user", "related.ip", "threat.technique.id")))),
    Dashboard("endpoints", "Computers and network", "Alerts that concern a computer: which ones, what kind of activity, and "
              "the addresses they talked to.", (
        Panel("n1", "High and critical computer alerts", "number", _ENDPOINT + SERIOUS, width=4),
        Panel("n2", "Computers with alerts", "number", _ENDPOINT, by="related.hosts", width=4),
        Panel("n3", "All computer alerts", "number", _ENDPOINT, width=4),
        Panel("t1", "Computer alerts over time, by severity", "time", _ENDPOINT, by="ala.severity", width=12),
        Panel("b1", "Computers with the most alerts", "bars", _ENDPOINT, by="related.hosts"),
        Panel("b2", "Kinds of activity", "bars", _ENDPOINT, by="ala.family"),
        Panel("b3", "IP addresses with the most alerts", "bars", _ENDPOINT, by="related.ip"),
        Panel("l1", "Latest computer alerts", "table", _ENDPOINT, size=25, width=12, columns=(
            "ala.severity", "ala.score", "rule.name", "related.hosts", "related.user", "related.ip", "threat.technique.id")))),
)
DASHBOARD_IDS = tuple(d.id for d in DASHBOARDS)

ALERT_RULES: tuple[Alert, ...] = (
    Alert("incidents", "High and critical incidents", "ALA opened an incident of high or critical severity, or raised one to it.",
          INCIDENTS + SERIOUS, "high", "incident"),
    Alert("critical", "Critical alerts", "A single ALA alert of critical severity, often on an important system.",
          (*ALERTS, ("ala.severity", ("critical",))), "critical"),
    Alert("cloud", "Serious cloud alerts", "An ALA alert of high or critical severity about a cloud account or cloud service.",
          ALERTS + CLOUD + SERIOUS, "high"),
)


def slug(tenant: str) -> str:
    """The organisation in object IDs. Different organisations never share one, whatever characters they use."""
    s = re.sub(r"[^a-z0-9]+", "_", tenant.lower()).strip("_")[:40]
    return s if s and s == tenant else f"{s or 't'}_{hashlib.sha256(tenant.encode()).hexdigest()[:6]}"


_MARK = re.compile(r"\[ALA ([a-z0-9_]{1,48}) ([0-9a-f]{12})\]")


def mark(tenant_slug: str, digest: str) -> str:
    """Written into everything ALA creates. It tells ALA's own objects from other people's, and which version it is."""
    return f"[ALA {tenant_slug} {digest}]"


def read_mark(text: object) -> tuple[str, str] | None:
    m = _MARK.search(text) if isinstance(text, str) else None
    return (m[1], m[2]) if m else None


# ------------------------------------------------------------- shown before anything is written
EFFECT = ("Creates the ticked dashboards and alert rules in the SIEM, and updates the ones ALA made before. Objects made by "
          "other people are never touched.")
PROS = ("Analysts see ALA's findings where they already work, with the same severities and ATT&CK techniques.",
        "Alert rules in the SIEM can mail, page or open tickets with the notifications you already have there.",
        "Detection rules keep working in the SIEM even while ALA is down.")
CONS = ("Detection rules search your logs on a schedule and add load to the SIEM: start with the most severe ones.",
        "Where ALA reads the same logs, one event can raise an alert from ALA and one from the SIEM.",
        "Changes that people made in the SIEM to ALA's own objects are replaced; the snapshot keeps them for roll back.")
