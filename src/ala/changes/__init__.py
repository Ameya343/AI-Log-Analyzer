"""Recorded, reversible state changes.

Every change to triage state, suppressions, attack patterns, integrations or rule enablement goes
through :func:`perform`, whether an analyst clicked a button or approved an assistant suggestion:

1. the caller's permission for that action is checked, and the limits of their role (:func:`check_limits`: the
   highest severity it may close, the longest suppression). The assistant never adds permissions;
2. every object the action touches is snapshotted (**before**);
3. the action runs through the same code the REST endpoints use;
4. every touched object is snapshotted again (**after**);
5. the change row (who, when, origin, parameters, the reasons and pros/cons the user saw, both
   snapshots and their SHA-256) is signed with the tenant's Ed25519 key and stored, and the
   hash-chained audit log records it.

:func:`rollback` restores the *before* state of exactly the fields the change touched, after
checking nobody changed those fields since (otherwise it refuses rather than overwrite newer work).
A rollback is itself a recorded change, so it can be rolled back too.
"""
from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable, Iterable, Literal

from pydantic import BaseModel, Field, PrivateAttr, ValidationError, model_validator

from ..security.rbac import SEVERITIES
from ..siem import content as siem_text
from ..util.ids import random_id
from ..util.jsonutil import canonical_json
from ..util.timeutil import parse_time, to_iso, utcnow

log = logging.getLogger("ala.changes")

LABELS = ("true_positive", "false_positive", "benign_true_positive")
HARMLESS = ("false_positive", "benign_true_positive")


class ChangeError(Exception):
    status = 400

    def __init__(self, message: str, details: Any = None) -> None:
        super().__init__(message)
        self.details = details


class NotFoundError(ChangeError):
    status = 404


class PermissionDeniedError(ChangeError):
    status = 403


class ConflictError(ChangeError):
    status = 409


def sha(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


# ===================================================================== objects
@dataclass(frozen=True)
class ObjectType:
    """How to snapshot and restore one kind of object. ``fields`` are the attributes a rollback
    compares and restores; ``None`` means the whole object (create/delete semantics)."""
    name: str
    load: Callable[[Any, str, str], dict | None]
    restore: Callable[[Any, str, str, dict | None], None]
    fields: tuple[str, ...] | None = None
    # asks the other system again before a comparison, for objects that live outside ALA's database
    refresh: Callable[[Any, str, list[str]], None] | None = None
    # puts many objects back in one step, all or nothing: (ctx, tenant, before, wanted, parameters of the change) -> notes
    restore_many: Callable[[Any, str, dict[str, Any], dict[str, Any], dict[str, Any]], list[str]] | None = None


def _sign_and_save_incident(ctx: Any, inc: Any) -> None:
    inc.updated_at = to_iso(utcnow())
    ctx.engine.correlator._sign(inc)
    ctx.store.upsert_incident(inc)


def _sign_and_save_detection(ctx: Any, d: Any) -> None:
    d.updated_at = to_iso(utcnow())
    ctx.engine.correlator._sign(d)
    ctx.store.upsert_detection(d)


def _load_incident(ctx: Any, tenant: str, oid: str) -> dict | None:
    inc = ctx.store.get_incident(tenant, oid)
    return inc.to_dict() if inc else None


def _restore_incident(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    inc = ctx.store.get_incident(tenant, oid)
    if inc is None or state is None:
        raise ConflictError(f"incident {oid} no longer exists")
    for f in INCIDENT.fields or ():
        setattr(inc, f, state.get(f))
    _sign_and_save_incident(ctx, inc)


def _load_detection(ctx: Any, tenant: str, oid: str) -> dict | None:
    d = ctx.store.get_detection(tenant, oid)
    return d.to_dict() if d else None


def _restore_detection(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    d = ctx.store.get_detection(tenant, oid)
    if d is None or state is None:
        raise ConflictError(f"detection {oid} no longer exists")
    for f in DETECTION.fields or ():
        setattr(d, f, state.get(f))
    _sign_and_save_detection(ctx, d)


def _load_suppression(ctx: Any, tenant: str, oid: str) -> dict | None:
    return ctx.store.get_suppression(tenant, oid)


def _restore_suppression(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    if state is None:
        ctx.store.delete_suppression(tenant, oid)
    else:
        ctx.store.put_suppression({**state, "tenant_id": tenant, "id": oid})
    ctx.engine.correlator.invalidate_suppressions(tenant)


def _load_verdict(ctx: Any, tenant: str, oid: str) -> dict | None:
    return next((v for v in ctx.store.list_verdicts(tenant) if v["id"] == oid), None)


def _restore_verdict(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    # verdicts feed model training: a rolled-back verdict must not keep teaching the models
    if state is None:
        ctx.store.delete_verdicts(tenant, [oid])
    else:
        from ..store.db import verdicts
        from sqlalchemy import insert
        if _load_verdict(ctx, tenant, oid) is None:
            with ctx.store.engine.begin() as c:
                c.execute(insert(verdicts).values(**{**state, "tenant_id": tenant, "id": oid}))


def _load_custom_rule(ctx: Any, tenant: str, oid: str) -> dict | None:
    return ctx.store.get_custom_rule(tenant, oid)


def _restore_custom_rule(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    if state is None:
        ctx.store.delete_custom_rule(tenant, oid)
    else:
        ctx.store.put_custom_rule({**state, "tenant_id": tenant, "id": oid})
    ctx.rules_changed()


def _load_rule_switch(ctx: Any, tenant: str, oid: str) -> dict | None:
    return {"rule_id": oid, "disabled": oid in set(ctx.tenant_settings(tenant).get("disabled_rules") or [])}


def _restore_rule_switch(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    set_rule_disabled(ctx, tenant, oid, bool((state or {}).get("disabled")))


def _load_integration(ctx: Any, tenant: str, oid: str) -> dict | None:
    return ctx.store.get_integration(tenant, oid)


def _restore_integration(ctx: Any, tenant: str, oid: str, state: dict | None) -> None:
    if state is None:
        ctx.store.delete_integration(tenant, oid)
    else:
        ctx.store.put_integration({**state, "tenant_id": tenant, "id": oid})
    ctx.integrations_changed(tenant)


def _refresh_siem(ctx: Any, tenant: str, oids: list[str]) -> None:
    for row_id in {o.partition("/")[0] for o in oids}:
        ctx.siem.reload(tenant, row_id)


def _restore_siem(ctx: Any, tenant: str, before: dict[str, Any], wanted: dict[str, Any], params: dict[str, Any]) -> list[str]:
    notes: list[str] = []
    for row_id in sorted({o.partition("/")[0] for o in wanted}):
        part = {o.partition("/")[2]: s for o, s in wanted.items() if o.startswith(f"{row_id}/")}
        notes += ctx.siem.apply(tenant, row_id, part, before={k: before[f"{row_id}/{k}"] for k in part},
                                restart=bool(params.get("restart")))["notes"]
    return notes


INCIDENT = ObjectType("incident", _load_incident, _restore_incident, ("status", "assignee", "verdict"))
DETECTION = ObjectType("detection", _load_detection, _restore_detection, ("verdict", "status"))
SUPPRESSION = ObjectType("suppression", _load_suppression, _restore_suppression)
VERDICT = ObjectType("verdict", _load_verdict, _restore_verdict)
CUSTOM_RULE = ObjectType("custom_rule", _load_custom_rule, _restore_custom_rule,
                         ("rule_id", "title", "kind", "yaml", "status", "sha256", "version"))
RULE_SWITCH = ObjectType("rule_switch", _load_rule_switch, _restore_rule_switch, ("disabled",))
INTEGRATION = ObjectType("integration", _load_integration, _restore_integration,
                         ("kind", "name", "enabled", "config", "secrets"))
# a dashboard, alert or rule file that ALA made in a SIEM; the ID is "<integration>/<key>"
SIEM = ObjectType("siem", lambda ctx, tenant, oid: ctx.siem.load(tenant, oid),
                  lambda ctx, tenant, oid, state: ctx.siem.restore(tenant, oid, state), refresh=_refresh_siem,
                  restore_many=_restore_siem)
OBJECT_TYPES = {t.name: t for t in (INCIDENT, DETECTION, SUPPRESSION, VERDICT, CUSTOM_RULE, RULE_SWITCH,
                                    INTEGRATION, SIEM)}


def ref_key(otype: str, oid: str) -> str:
    return f"{otype}:{oid}"


def split_key(key: str) -> tuple[ObjectType, str]:
    otype, _, oid = key.partition(":")
    if otype not in OBJECT_TYPES or not oid:
        raise ChangeError(f"bad object reference {key!r}")
    return OBJECT_TYPES[otype], oid


def touched(otype: ObjectType, state: dict | None) -> Any:
    if state is None:
        return None
    if otype.fields is None:
        return state
    return {f: state.get(f) for f in otype.fields}


def set_rule_disabled(ctx: Any, tenant: str, rule_id: str, disabled: bool) -> None:
    cur = ctx.tenant_settings(tenant)
    ids = [r for r in (cur.get("disabled_rules") or []) if r != rule_id]
    if disabled:
        ids.append(rule_id)
    cur["disabled_rules"] = sorted(ids)
    ctx.store.update_tenant(tenant, settings=cur)
    ctx.rules_changed()


# ===================================================================== actions
class _P(BaseModel):
    model_config = {"extra": "forbid"}


class IncidentStatusParams(_P):
    incident_id: str = Field(min_length=1, max_length=48)
    status: Literal["open", "closed"]
    verdict: Literal["true_positive", "false_positive", "benign_true_positive"] | None = None
    assignee: str | None = Field(default=None, max_length=200)


class IncidentAssignParams(_P):
    incident_id: str = Field(min_length=1, max_length=48)
    assignee: str = Field(min_length=1, max_length=200)


class IncidentVerdictParams(_P):
    incident_id: str = Field(min_length=1, max_length=48)
    label: Literal["true_positive", "false_positive", "benign_true_positive"]
    comment: str | None = Field(default=None, max_length=4000)


class DetectionVerdictParams(_P):
    detection_id: str = Field(min_length=1, max_length=48)
    label: Literal["true_positive", "false_positive", "benign_true_positive"]
    comment: str | None = Field(default=None, max_length=4000)


class SuppressionAddParams(_P):
    entity_type: str | None = Field(default=None, max_length=32)
    entity_value: str | None = Field(default=None, max_length=255)
    technique: str | None = Field(default=None, max_length=32)
    rule_id: str | None = Field(default=None, max_length=128)
    reason: str = Field(min_length=3, max_length=2000)
    days: int = Field(default=7, ge=1, le=365)

    @model_validator(mode="after")
    def _names_something(self) -> "SuppressionAddParams":
        if not (self.entity_value or self.technique or self.rule_id):
            raise ValueError("a suppression must name an entity, technique or rule")
        return self


class SuppressionRemoveParams(_P):
    suppression_id: str = Field(min_length=1, max_length=40)


class RuleSwitchParams(_P):
    rule_id: str = Field(min_length=1, max_length=200)


class CustomRuleSaveParams(_P):
    yaml: str = Field(min_length=10, max_length=200_000)
    status: Literal["draft", "enabled", "disabled"] = "draft"
    row_id: str | None = Field(default=None, max_length=40)


class CustomRuleStatusParams(_P):
    row_id: str = Field(min_length=1, max_length=40)
    status: Literal["draft", "enabled", "disabled"]


class CustomRuleDeleteParams(_P):
    row_id: str = Field(min_length=1, max_length=40)


class IntegrationSaveParams(_P):
    kind: str = Field(min_length=3, max_length=48)
    name: str = Field(min_length=1, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)   # write-only; empty value keeps the stored one
    enabled: bool = True
    row_id: str | None = Field(default=None, max_length=40)


class IntegrationSwitchParams(_P):
    row_id: str = Field(min_length=1, max_length=40)
    enabled: bool


class IntegrationDeleteParams(_P):
    row_id: str = Field(min_length=1, max_length=40)


class SiemChoice(_P):
    """What the user ticked on the page "Dashboards and alerts"."""
    dashboards: list[Literal["overview", "cloud", "attack", "identity", "endpoints"]] = Field(default_factory=list, max_length=5)
    alerts: bool = True
    rules: bool = False
    products: list[Literal["windows", "linux", "macos", "aws", "azure", "gcp", "m365", "okta", "github", "kubernetes",
                           "web"]] = Field(default_factory=list, max_length=11)
    origins: list[Literal["own", "community", "custom"]] = Field(default_factory=lambda: ["own", "community", "custom"],
                                                                 max_length=3)
    min_level: Literal["medium", "high", "critical"] = "high"
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def _names_products(self) -> "SiemChoice":
        if self.rules and not (self.products and self.origins):
            raise ValueError("choose at least one kind of log and one source of rules")
        return self


class SiemDeployParams(_P):
    integration_id: str = Field(min_length=1, max_length=40)
    choice: SiemChoice
    plan_sha: str = Field(pattern=r"^[0-9a-f]{64}$")
    prune: bool = False
    restart: bool = False
    acknowledged: Literal[True]
    _plan: dict[str, Any] = PrivateAttr(default_factory=dict)


class SiemRemoveParams(_P):
    integration_id: str = Field(min_length=1, max_length=40)
    restart: bool = False
    acknowledged: Literal[True]
    _keys: list[str] = PrivateAttr(default_factory=list)
    _notes: list[str] = PrivateAttr(default_factory=list)


@dataclass
class Applied:
    result: dict[str, Any]
    created: list[str] = field(default_factory=list)   # ref keys of objects the action created


@dataclass(frozen=True)
class ActionSpec:
    name: str
    title: str
    permission: str
    params: type[BaseModel]
    effect: str
    pros: tuple[str, ...]
    cons: tuple[str, ...]
    risk: Literal["low", "medium", "high"]
    targets: Callable[[Any, str, Any], list[str]]
    apply: Callable[[Any, Any, Any], Applied]
    summary: Callable[[Any], str]
    assistant_allowed: bool = False


def _incident_or_404(ctx: Any, tenant: str, oid: str) -> Any:
    inc = ctx.store.get_incident(tenant, oid)
    if inc is None:
        raise NotFoundError("incident not found")
    return inc


def _detection_or_404(ctx: Any, tenant: str, oid: str) -> Any:
    d = ctx.store.get_detection(tenant, oid)
    if d is None:
        raise NotFoundError("detection not found")
    return d


# ---------------------------------------------------------------- incidents
def _t_incident_status(ctx: Any, tenant: str, m: IncidentStatusParams) -> list[str]:
    _incident_or_404(ctx, tenant, m.incident_id)
    return [ref_key("incident", m.incident_id)]


def _a_incident_status(ctx: Any, p: Any, m: IncidentStatusParams) -> Applied:
    inc = _incident_or_404(ctx, p.tenant_id, m.incident_id)
    inc.status = m.status
    created = []
    if m.assignee is not None:
        inc.assignee = m.assignee
    if m.verdict:
        inc.verdict = m.verdict
        v = ctx.store.add_verdict(tenant_id=p.tenant_id, detection_id=None, incident_id=m.incident_id,
                                  analyst=p.username, label=m.verdict, comment=None)
        created.append(ref_key("verdict", v["id"]))
    _sign_and_save_incident(ctx, inc)
    return Applied({"status": inc.status}, created)


def _t_incident_assign(ctx: Any, tenant: str, m: IncidentAssignParams) -> list[str]:
    _incident_or_404(ctx, tenant, m.incident_id)
    return [ref_key("incident", m.incident_id)]


def _a_incident_assign(ctx: Any, p: Any, m: IncidentAssignParams) -> Applied:
    inc = _incident_or_404(ctx, p.tenant_id, m.incident_id)
    inc.assignee = m.assignee
    _sign_and_save_incident(ctx, inc)
    return Applied({"assignee": inc.assignee})


def _t_incident_verdict(ctx: Any, tenant: str, m: IncidentVerdictParams) -> list[str]:
    inc = _incident_or_404(ctx, tenant, m.incident_id)
    return [ref_key("incident", inc.id)] + [ref_key("detection", d) for d in inc.detection_ids]


def _a_incident_verdict(ctx: Any, p: Any, m: IncidentVerdictParams) -> Applied:
    inc = _incident_or_404(ctx, p.tenant_id, m.incident_id)
    created = []
    for did in inc.detection_ids:
        d = ctx.store.get_detection(p.tenant_id, did)
        if d and not d.verdict:
            d.verdict = m.label
            _sign_and_save_detection(ctx, d)
            v = ctx.store.add_verdict(tenant_id=p.tenant_id, detection_id=did, incident_id=inc.id,
                                      analyst=p.username, label=m.label, comment=m.comment)
            created.append(ref_key("verdict", v["id"]))
    inc.verdict = m.label
    _sign_and_save_incident(ctx, inc)
    return Applied({"verdict": m.label}, created)


def _t_detection_verdict(ctx: Any, tenant: str, m: DetectionVerdictParams) -> list[str]:
    _detection_or_404(ctx, tenant, m.detection_id)
    return [ref_key("detection", m.detection_id)]


def _a_detection_verdict(ctx: Any, p: Any, m: DetectionVerdictParams) -> Applied:
    d = _detection_or_404(ctx, p.tenant_id, m.detection_id)
    d.verdict = m.label
    if m.label == "false_positive":
        d.status = "closed"
    _sign_and_save_detection(ctx, d)
    v = ctx.store.add_verdict(tenant_id=p.tenant_id, detection_id=d.id, incident_id=d.incident_id,
                              analyst=p.username, label=m.label, comment=m.comment)
    return Applied({"verdict": m.label}, [ref_key("verdict", v["id"])])


# ------------------------------------------------------------- suppressions
def _a_suppression_add(ctx: Any, p: Any, m: SuppressionAddParams) -> Applied:
    row = ctx.store.add_suppression(tenant_id=p.tenant_id, entity_type=m.entity_type, entity_value=m.entity_value,
                                    technique=m.technique, rule_id=m.rule_id, reason=m.reason,
                                    created_by=p.username, expires_at=to_iso(utcnow() + timedelta(days=m.days)))
    ctx.engine.correlator.invalidate_suppressions(p.tenant_id)
    return Applied(row, [ref_key("suppression", row["id"])])


def _t_suppression_remove(ctx: Any, tenant: str, m: SuppressionRemoveParams) -> list[str]:
    if ctx.store.get_suppression(tenant, m.suppression_id) is None:
        raise NotFoundError("not found")
    return [ref_key("suppression", m.suppression_id)]


def _a_suppression_remove(ctx: Any, p: Any, m: SuppressionRemoveParams) -> Applied:
    if not ctx.store.delete_suppression(p.tenant_id, m.suppression_id):
        raise NotFoundError("not found")
    ctx.engine.correlator.invalidate_suppressions(p.tenant_id)
    return Applied({"status": "deleted"})


# -------------------------------------------------------------------- rules
def _known_rule(ctx: Any, tenant: str, rule_id: str) -> bool:
    rules, corrs = ctx.visible_rules(tenant)
    return any(r.id == rule_id or r.local_id == rule_id for r in rules + corrs)


def _t_rule_switch(ctx: Any, tenant: str, m: RuleSwitchParams) -> list[str]:
    if not _known_rule(ctx, tenant, m.rule_id) and m.rule_id not in (ctx.tenant_settings(tenant)
                                                                    .get("disabled_rules") or []):
        raise NotFoundError("rule not found")
    return [ref_key("rule_switch", m.rule_id)]


def _a_rule_disable(ctx: Any, p: Any, m: RuleSwitchParams) -> Applied:
    set_rule_disabled(ctx, p.tenant_id, m.rule_id, True)
    return Applied({"rule_id": m.rule_id, "disabled": True})


def _a_rule_enable(ctx: Any, p: Any, m: RuleSwitchParams) -> Applied:
    set_rule_disabled(ctx, p.tenant_id, m.rule_id, False)
    return Applied({"rule_id": m.rule_id, "disabled": False})


def _t_custom_save(ctx: Any, tenant: str, m: CustomRuleSaveParams) -> list[str]:
    if m.row_id:
        if ctx.store.get_custom_rule(tenant, m.row_id) is None:
            raise NotFoundError("attack pattern not found")
        return [ref_key("custom_rule", m.row_id)]
    return []


def _a_custom_save(ctx: Any, p: Any, m: CustomRuleSaveParams) -> Applied:
    from ..detect.patterns import save_custom_rule
    row, created = save_custom_rule(ctx, p.tenant_id, p.username, m.yaml, m.status, m.row_id)
    return Applied(row, [ref_key("custom_rule", row["id"])] if created else [])


def _t_custom_row(ctx: Any, tenant: str, m: Any) -> list[str]:
    if ctx.store.get_custom_rule(tenant, m.row_id) is None:
        raise NotFoundError("attack pattern not found")
    return [ref_key("custom_rule", m.row_id)]


def _a_custom_status(ctx: Any, p: Any, m: CustomRuleStatusParams) -> Applied:
    row = ctx.store.get_custom_rule(p.tenant_id, m.row_id)
    if m.status == "enabled":
        from ..detect.patterns import compile_custom
        compile_custom(ctx, p.tenant_id, row["yaml"])   # never enable a rule that no longer compiles
    ctx.store.put_custom_rule({**row, "status": m.status, "updated_by": p.username, "updated_at": to_iso(utcnow())})
    ctx.rules_changed()
    return Applied({"id": m.row_id, "status": m.status})


def _a_custom_delete(ctx: Any, p: Any, m: CustomRuleDeleteParams) -> Applied:
    ctx.store.delete_custom_rule(p.tenant_id, m.row_id)
    ctx.rules_changed()
    return Applied({"status": "deleted"})


# ------------------------------------------------------------- integrations
def _t_integration_save(ctx: Any, tenant: str, m: IntegrationSaveParams) -> list[str]:
    if m.row_id:
        if ctx.store.get_integration(tenant, m.row_id) is None:
            raise NotFoundError("integration not found")
        return [ref_key("integration", m.row_id)]
    return []


def _a_integration_save(ctx: Any, p: Any, m: IntegrationSaveParams) -> Applied:
    row, created = ctx.integrations.save(p.tenant_id, p.username, kind=m.kind, name=m.name, config=m.config,
                                         secrets=m.secrets, enabled=m.enabled, row_id=m.row_id)
    return Applied(ctx.integrations.public(row), [ref_key("integration", row["id"])] if created else [])


def _t_integration_row(ctx: Any, tenant: str, m: Any) -> list[str]:
    if ctx.store.get_integration(tenant, m.row_id) is None:
        raise NotFoundError("integration not found")
    return [ref_key("integration", m.row_id)]


def _a_integration_switch(ctx: Any, p: Any, m: IntegrationSwitchParams) -> Applied:
    ctx.integrations.switch(p.tenant_id, m.row_id, m.enabled)
    return Applied({"id": m.row_id, "enabled": m.enabled})


def _a_integration_delete(ctx: Any, p: Any, m: IntegrationDeleteParams) -> Applied:
    ctx.store.delete_integration(p.tenant_id, m.row_id)
    ctx.integrations_changed(p.tenant_id)
    return Applied({"status": "deleted"})


def _t_siem_deploy(ctx: Any, tenant: str, m: SiemDeployParams) -> list[str]:
    from ..siem import SiemError, choice_of
    try:
        plan = ctx.siem.plan(tenant, m.integration_id, choice_of(m.choice), prune=m.prune)
    except SiemError as exc:
        raise ChangeError(str(exc)) from exc
    if plan["plan_sha"] != m.plan_sha:
        raise ConflictError("the SIEM or ALA's rules changed since the preview: look at the new preview and confirm again")
    if not plan["_write"]:
        raise ChangeError("there is nothing to do: everything you chose is already there")
    m._plan = plan
    return [ref_key("siem", f"{m.integration_id}/{k}") for k in plan["_write"]]


def _a_siem_deploy(ctx: Any, p: Any, m: SiemDeployParams) -> Applied:
    return Applied(ctx.siem.apply(p.tenant_id, m.integration_id, m._plan["_write"], before=m._plan["_before"],
                                  restart=m.restart,
                                  unchanged=[o["key"] for o in m._plan["objects"] if o["status"] == "same"]))


def _t_siem_remove(ctx: Any, tenant: str, m: SiemRemoveParams) -> list[str]:
    from ..siem import SiemError
    try:
        m._keys, m._notes = ctx.siem.removable(tenant, m.integration_id)
    except SiemError as exc:
        raise ChangeError(str(exc)) from exc
    if not m._keys:
        raise ChangeError("ALA has nothing in this SIEM that could be removed")
    return [ref_key("siem", f"{m.integration_id}/{k}") for k in m._keys]


def _a_siem_remove(ctx: Any, p: Any, m: SiemRemoveParams) -> Applied:
    r = ctx.siem.apply(p.tenant_id, m.integration_id, dict.fromkeys(m._keys), restart=m.restart)
    return Applied({**r, "notes": m._notes + r["notes"]})


def _none(ctx: Any, tenant: str, m: Any) -> list[str]:
    return []


_LABEL_TEXT = {"true_positive": "true positive", "false_positive": "false positive",
               "benign_true_positive": "benign true positive"}

ACTIONS: dict[str, ActionSpec] = {s.name: s for s in (
    ActionSpec(
        "incident.set_status", "Change incident status", "incidents:triage", IncidentStatusParams,
        "Sets the incident's status (open or closed), and optionally its assignee and verdict. Detections "
        "already in it keep their own status; new matching activity can still reopen or extend it.",
        ("Keeps the queue focused on incidents that still need work.",
         "The verdict is recorded as feedback for model training."),
        ("Closing a real attack hides it from the open queue until new activity arrives.",),
        "medium", _t_incident_status, _a_incident_status,
        lambda m: f"{'Close' if m.status == 'closed' else 'Reopen'} incident {m.incident_id}"
                  + (f" as {_LABEL_TEXT[m.verdict]}" if m.verdict else ""),
        assistant_allowed=True),
    ActionSpec(
        "incident.assign", "Assign incident", "incidents:triage", IncidentAssignParams,
        "Sets who owns the investigation of this incident.",
        ("Makes ownership explicit so the incident is not worked twice or forgotten.",),
        ("The previous assignee loses ownership.",),
        "low", _t_incident_assign, _a_incident_assign,
        lambda m: f"Assign incident {m.incident_id} to {m.assignee}", assistant_allowed=True),
    ActionSpec(
        "incident.verdict", "Set incident verdict", "incidents:triage", IncidentVerdictParams,
        "Records the verdict on the incident and on each of its detections that has no verdict yet.",
        ("Feeds the false-positive feedback loop that retrains the models.",
         "Documents the decision for auditors."),
        ("A wrong verdict teaches the models the wrong lesson until it is rolled back.",),
        "medium", _t_incident_verdict, _a_incident_verdict,
        lambda m: f"Mark incident {m.incident_id} as {_LABEL_TEXT[m.label]}", assistant_allowed=True),
    ActionSpec(
        "detection.verdict", "Set detection verdict", "alerts:triage", DetectionVerdictParams,
        "Records the verdict on one detection; a false positive also closes that detection.",
        ("Feeds the false-positive feedback loop that retrains the models.",),
        ("A wrong false-positive verdict closes a real detection.",),
        "medium", _t_detection_verdict, _a_detection_verdict,
        lambda m: f"Mark detection {m.detection_id} as {_LABEL_TEXT[m.label]}", assistant_allowed=True),
    ActionSpec(
        "suppression.add", "Add suppression", "suppressions:write", SuppressionAddParams,
        "Stops new detections for the named entity, technique or rule from raising alerts until the "
        "suppression expires. Events are still stored and analysed.",
        ("Removes known-benign noise so real alerts stand out.", "Expires on its own."),
        ("An attacker using the suppressed entity or technique goes unnoticed while it is active.",
         "Too broad a suppression hides more than intended."),
        "high", _none, _a_suppression_add,
        lambda m: "Suppress " + ", ".join(x for x in (
            f"{m.entity_type or 'entity'}:{m.entity_value}" if m.entity_value else "",
            f"technique {m.technique}" if m.technique else "", f"rule {m.rule_id}" if m.rule_id else "") if x)
                  + f" for {m.days} days", assistant_allowed=True),
    ActionSpec(
        "suppression.remove", "Remove suppression", "suppressions:write", SuppressionRemoveParams,
        "Deletes a suppression so matching activity raises alerts again.",
        ("Restores full visibility.",), ("Known-benign noise returns to the queue.",),
        "low", _t_suppression_remove, _a_suppression_remove,
        lambda m: f"Remove suppression {m.suppression_id}", assistant_allowed=True),
    ActionSpec(
        "rule.disable", "Disable rule for this organisation", "rules:write", RuleSwitchParams,
        "Turns one detection rule off for this organisation only. Other organisations are unaffected.",
        ("Silences a rule that does not fit this environment.",),
        ("The ATT&CK techniques that only this rule covers lose detection coverage.",),
        "high", _t_rule_switch, _a_rule_disable, lambda m: f"Disable rule {m.rule_id}", assistant_allowed=True),
    ActionSpec(
        "rule.enable", "Enable rule for this organisation", "rules:write", RuleSwitchParams,
        "Turns a rule that was disabled for this organisation back on.",
        ("Restores detection coverage.",), ("The rule's alerts return, including any noise it produced.",),
        "low", _t_rule_switch, _a_rule_enable, lambda m: f"Enable rule {m.rule_id}", assistant_allowed=True),
    ActionSpec(
        "pattern.save", "Save attack pattern", "rules:write", CustomRuleSaveParams,
        "Creates or updates a Sigma rule that applies to this organisation only.",
        ("Adds detection for a new attack pattern without a release.",),
        ("A broad rule can flood the queue.",), "medium", _t_custom_save, _a_custom_save,
        lambda m: ("Update" if m.row_id else "Create") + f" attack pattern ({m.status})"),
    ActionSpec(
        "pattern.set_status", "Change attack pattern status", "rules:write", CustomRuleStatusParams,
        "Enables, disables or returns to draft an organisation-specific rule.",
        ("Enabling adds detection coverage.",), ("Disabling removes it.",), "medium", _t_custom_row,
        _a_custom_status, lambda m: f"Set attack pattern {m.row_id} to {m.status}"),
    ActionSpec(
        "pattern.delete", "Delete attack pattern", "rules:write", CustomRuleDeleteParams,
        "Deletes an organisation-specific rule (the snapshot keeps it for rollback).",
        ("Removes an obsolete rule.",), ("Its detection coverage is lost.",), "medium", _t_custom_row,
        _a_custom_delete, lambda m: f"Delete attack pattern {m.row_id}"),
    ActionSpec(
        "integration.save", "Save integration", "connectors:write", IntegrationSaveParams,
        "Creates or updates a connection to an LLM, SIEM or API. Credentials are encrypted and never shown again.",
        ("Connects ALA to more data sources and destinations.",),
        ("A wrong endpoint or credential stops that data flow.",), "medium", _t_integration_save,
        _a_integration_save, lambda m: ("Update" if m.row_id else "Add") + f" integration {m.name} ({m.kind})"),
    ActionSpec(
        "integration.set_enabled", "Enable or disable integration", "connectors:write", IntegrationSwitchParams,
        "Turns an integration on or off without deleting its settings.",
        ("Stops a misbehaving connection immediately.",), ("Data stops flowing while it is off.",), "low",
        _t_integration_row, _a_integration_switch,
        lambda m: f"{'Enable' if m.enabled else 'Disable'} integration {m.row_id}"),
    ActionSpec(
        "integration.delete", "Delete integration", "connectors:write", IntegrationDeleteParams,
        "Deletes an integration (the encrypted snapshot keeps it for rollback).",
        ("Removes an unused connection and its credentials.",), ("Data stops flowing.",), "medium",
        _t_integration_row, _a_integration_delete, lambda m: f"Delete integration {m.row_id}"),
    ActionSpec(
        "siem.deploy", "Create dashboards and alerts in a SIEM", "siem:deploy", SiemDeployParams, siem_text.EFFECT,
        siem_text.PROS, siem_text.CONS, "medium", _t_siem_deploy, _a_siem_deploy,
        lambda m: f"Create or update ALA's dashboards and alerts in {m._plan.get('integration', {}).get('name', 'a SIEM')} "
                  f"({len(m._plan.get('_write', {}))} objects)"),
    ActionSpec(
        "siem.remove", "Remove ALA's dashboards and alerts from a SIEM", "siem:deploy", SiemRemoveParams,
        "Deletes the dashboards, alerts and rules that ALA made in this SIEM. Objects made by other people stay.",
        ("Leaves the SIEM as it was before ALA.", "The snapshot can bring everything back."),
        ("Analysts who work in the SIEM lose ALA's dashboards.", "Detection rules that ran in the SIEM stop."), "medium",
        _t_siem_remove, _a_siem_remove, lambda m: f"Remove ALA's {len(m._keys)} objects from a SIEM"),
)}


def describe(action: str) -> dict[str, Any]:
    s = ACTIONS[action]
    return {"action": s.name, "title": s.title, "permission": s.permission, "effect": s.effect,
            "pros": list(s.pros), "cons": list(s.cons), "risk": s.risk, "reversible": True}


def validate(action: str, params: dict[str, Any]) -> BaseModel:
    spec = ACTIONS.get(action)
    if spec is None:
        raise ChangeError(f"unknown action {action!r}")
    try:
        return spec.params.model_validate(params)
    except ValidationError as exc:
        raise ChangeError("invalid parameters", [e.get("msg") for e in exc.errors()]) from exc


# ================================================================= role limits
def _check_severity(p: Any, *severities: str) -> None:
    top = p.access.rules.max_severity
    severities = tuple("low" if s == "informational" else s for s in severities)
    worst = max(severities, key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES))
    if worst not in SEVERITIES or SEVERITIES.index(worst) > SEVERITIES.index(top):
        raise PermissionDeniedError(f"your role closes or clears incidents and alerts up to {top} severity, and this one "
                                    f"is {worst}: assign it to somebody with a higher role")


def _check_days(p: Any, days: float) -> None:
    most = p.access.rules.max_suppress_days
    if days > most:
        raise PermissionDeniedError(f"your role may suppress for at most {most} day{'' if most == 1 else 's'}")


def check_limits(ctx: Any, p: Any, action: str, m: Any) -> None:
    """The rules of the caller's role. Setting something aside (closing it, calling it harmless, suppressing it) is
    limited; reopening it, calling it an attack or passing it on never is."""
    if action == "incident.set_status" and (m.status == "closed" or m.verdict in HARMLESS):
        _check_severity(p, _incident_or_404(ctx, p.tenant_id, m.incident_id).severity)
    elif action == "incident.verdict" and m.label in HARMLESS:
        inc = _incident_or_404(ctx, p.tenant_id, m.incident_id)
        # the verdict also goes to every alert in the incident that has none yet
        _check_severity(p, inc.severity, *(d.severity for d in ctx.store.get_detections(p.tenant_id, inc.detection_ids)
                                           if not d.verdict))
    elif action == "detection.verdict" and m.label in HARMLESS:
        _check_severity(p, _detection_or_404(ctx, p.tenant_id, m.detection_id).severity)
    elif action == "suppression.add":
        _check_days(p, m.days)


def _check_restore(p: Any, key: str, now: dict | None, target: dict | None) -> None:
    """Undoing a change can set something aside again, so the same limits apply to the state it brings back."""
    otype, _ = split_key(key)
    if target is None or touched(otype, now) == touched(otype, target):
        return
    if otype in (INCIDENT, DETECTION):
        set_aside = [f for f in ("status", "verdict") if target.get(f) in ("closed", *HARMLESS)
                     and target.get(f) != (now or {}).get(f)]
        if set_aside:
            _check_severity(p, str((now or target).get("severity")))
    elif otype is SUPPRESSION and target.get("expires_at"):
        _check_days(p, (parse_time(target["expires_at"]) - utcnow()).total_seconds() / 86400)


# ===================================================================== perform
def _refresh(ctx: Any, tenant: str, keys: Iterable[str]) -> None:
    by_type: dict[str, list[str]] = {}
    for k in keys:
        otype, oid = split_key(k)
        if otype.refresh:
            by_type.setdefault(otype.name, []).append(oid)
    for name, oids in by_type.items():
        OBJECT_TYPES[name].refresh(ctx, tenant, oids)            # type: ignore[misc]


def _snapshot(ctx: Any, tenant: str, keys: list[str]) -> dict[str, Any]:
    out = {}
    for k in keys:
        otype, oid = split_key(k)
        out[k] = otype.load(ctx, tenant, oid)
    return out


def _sign_row(ctx: Any, tenant: str, row: dict[str, Any]) -> str:
    return ctx.keys.sign(tenant, {k: v for k, v in row.items() if k not in ("signature", "seq", "rolled_back_by",
                                                                             "status")})


def verify_change(ctx: Any, row: dict[str, Any]) -> bool:
    body = {k: v for k, v in row.items() if k not in ("signature", "seq", "rolled_back_by", "status")}
    return ctx.keys.verify(row["tenant_id"], body, row.get("signature")) and \
        sha(row.get("before")) == row.get("before_sha256") and sha(row.get("after")) == row.get("after_sha256")


def perform(ctx: Any, p: Any, action: str, params: dict[str, Any] | BaseModel, *, origin: str = "manual",
            suggestion_id: str | None = None, reason: dict[str, Any] | None = None,
            acknowledged: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    """Apply an action and record it. Returns ``(change_row, action_result)``."""
    spec = ACTIONS.get(action)
    if spec is None:
        raise ChangeError(f"unknown action {action!r}")
    if not p.can(spec.permission):
        raise PermissionDeniedError(f"permission '{spec.permission}' required")
    m = params if isinstance(params, BaseModel) else validate(action, params)
    check_limits(ctx, p, action, m)
    tenant = p.tenant_id
    keys = spec.targets(ctx, tenant, m)
    before = _snapshot(ctx, tenant, keys)
    change_id = random_id("chg-")
    row: dict[str, Any] = {
        "id": change_id, "tenant_id": tenant, "ts": to_iso(utcnow()), "actor": p.username, "origin": origin,
        "action": action, "params": m.model_dump(exclude={"secrets"} if action == "integration.save" else None),
        "summary": spec.summary(m)[:500], "suggestion_id": suggestion_id, "acknowledged": bool(acknowledged or getattr(m, "acknowledged", False)),
        "reason": reason, "rollback_of": None, "rolled_back_by": None}
    if action == "integration.save":
        row["params"]["secrets"] = sorted(k for k, v in (m.secrets or {}).items() if v)   # names only
    try:
        applied = spec.apply(ctx, p, m)
    except ChangeError:
        raise
    except Exception as exc:
        note = f" (failed: {type(exc).__name__})"
        try:
            after = _snapshot(ctx, tenant, keys)
        except Exception:  # noqa: BLE001 - the other system may be the reason for the failure
            after, note = before, note + "; the state afterwards could not be read"
        row.update(status="failed", before=before, after=after, before_sha256=sha(before), after_sha256=sha(after),
                   summary=(row["summary"] + note)[:500])
        row["signature"] = _sign_row(ctx, tenant, row)
        ctx.store.add_change(row)
        ctx.audit.record(tenant, p.username, "change.failed", change_id, {"action": action, "origin": origin})
        raise
    for k in applied.created:
        before.setdefault(k, None)
    after = _snapshot(ctx, tenant, list(before))
    row.update(status="applied", before=before, after=after, before_sha256=sha(before), after_sha256=sha(after))
    row["signature"] = _sign_row(ctx, tenant, row)
    ctx.store.add_change(row)
    ctx.audit.record(tenant, p.username, "change.applied", change_id,
                     {"action": action, "origin": origin, "summary": row["summary"], "suggestion_id": suggestion_id,
                      "before_sha256": row["before_sha256"], "after_sha256": row["after_sha256"]})
    return row, applied.result


def real_key(ctx: Any, tenant: str, key: str) -> str:
    """Turns "user:<pseudonym>" back into the entity it stands for (masked roles only ever see pseudonyms)."""
    from ..security.masking import redactor_for
    kind = key.partition(":")[0]
    if kind not in ("user", "ip", "cloud_identity"):
        return key
    return redactor_for(ctx, tenant).resolve(key, ctx.store.entity_keys(tenant, kind))


def conflicts(ctx: Any, row: dict[str, Any], *, masked: bool = False) -> list[dict[str, Any]]:
    """Objects whose touched fields changed since this change was applied, ready to show: stored credentials are
    never included, and masked roles get pseudonyms."""
    from ..siem import SiemError
    out: list[dict[str, Any]] = []
    try:
        _refresh(ctx, row["tenant_id"], row.get("after") or {})
    except (SiemError, ValueError) as exc:
        return [{"object": next(iter(row["after"])), "expected": "as this change left it", "current": f"cannot be checked: {exc}"}]
    for k, after_state in (row.get("after") or {}).items():
        otype, oid = split_key(k)
        try:
            cur = otype.load(ctx, row["tenant_id"], oid)
        except SiemError as exc:                     # and do not wait for every other object of a SIEM that is away
            out.append({"object": k, "expected": "as this change left it", "current": f"cannot be checked: {exc}"})
            break
        if touched(otype, cur) != touched(otype, after_state):
            out.append({"object": k, "expected": _redact_state(otype, touched(otype, after_state), masked),
                        "current": _redact_state(otype, touched(otype, cur), masked)})
    return _mask(ctx, row["tenant_id"], out) if masked else out


def rollback(ctx: Any, p: Any, change_id: str, *, reason: str, acknowledged: bool) -> dict[str, Any]:
    tenant = p.tenant_id
    row = ctx.store.get_change(tenant, change_id)
    if row is None:
        raise NotFoundError("change not found")
    if not acknowledged:
        raise ChangeError("tick the confirmation box to roll back")
    if row["status"] != "applied" or row.get("rolled_back_by"):
        raise ConflictError("only an applied change that was not rolled back already can be rolled back")
    original = row
    while original.get("action") == "rollback" and original.get("rollback_of"):
        original = ctx.store.get_change(tenant, original["rollback_of"]) or {}
    perm = ACTIONS[original["action"]].permission if original.get("action") in ACTIONS else "settings:write"
    if not p.can(perm):
        raise PermissionDeniedError(f"permission '{perm}' required")
    if not verify_change(ctx, row):
        raise ConflictError("the change record's signature or snapshot hashes do not verify; refusing to restore "
                            "from a record that may have been tampered with")
    found = conflicts(ctx, row)
    if found:
        away = next((f["current"] for f in found if str(f["current"]).startswith("cannot be checked")), None)
        raise ConflictError(f"nothing was rolled back, because the present state {away}" if away else
                            "these objects changed after this change was applied; roll back the later changes "
                            "first or edit them by hand", found)
    new_id = random_id("chg-")
    if not ctx.store.link_rollback(tenant, change_id, new_id):
        raise ConflictError("this change is being rolled back by someone else")
    keys = list((row.get("before") or {}).keys())
    notes: list[str] = []
    try:
        before = _snapshot(ctx, tenant, keys)
        for k in keys:                       # refuse before anything is restored, never half-way
            otype, oid = split_key(k)
            _check_restore(p, k, before[k], row["before"][k])
            if otype is INTEGRATION and (row["before"][k] or {}).get("enabled"):
                try:
                    ctx.integrations.check_single_llm(tenant, row["before"][k]["kind"], oid)
                except ValueError as exc:
                    raise ConflictError(str(exc)) from exc
        together: dict[str, dict[str, Any]] = {}
        for k in keys:
            otype, oid = split_key(k)
            target = row["before"][k]
            if touched(otype, before[k]) != touched(otype, target):
                if otype.restore_many:
                    together.setdefault(otype.name, {})[oid] = target
                else:
                    otype.restore(ctx, tenant, oid, target)
        for name, wanted in together.items():
            notes += OBJECT_TYPES[name].restore_many(         # type: ignore[misc]
                ctx, tenant, {o: before[ref_key(name, o)] for o in wanted}, wanted, original.get("params") or {})
        after = _snapshot(ctx, tenant, keys)
    except Exception:
        ctx.store.unlink_rollback(tenant, change_id, new_id)
        raise
    rb = {"id": new_id, "tenant_id": tenant, "ts": to_iso(utcnow()), "actor": p.username, "origin": "rollback",
          "action": "rollback", "params": {"change_id": change_id}, "summary": f"Roll back: {row['summary']}"[:500],
          "suggestion_id": None, "acknowledged": True,
          "reason": {"why": reason[:2000], **({"notes": notes} if notes else {})}, "rollback_of": change_id,
          "rolled_back_by": None, "status": "applied", "before": before, "after": after,
          "before_sha256": sha(before), "after_sha256": sha(after)}
    rb["signature"] = _sign_row(ctx, tenant, rb)
    ctx.store.add_change(rb)
    ctx.audit.record(tenant, p.username, "change.rolled_back", change_id,
                     {"rollback_change": new_id, "reason": reason[:500], "after_sha256": rb["after_sha256"]})
    return rb


# ======================================================================= views
_SECRET_MARK = "[encrypted; never shown]"


def _mask(ctx: Any, tenant: str, doc: Any, *hints: Any) -> Any:
    from ..security.masking import redactor_for
    return redactor_for(ctx, tenant).redact(doc, *hints)


def _redact_state(otype: ObjectType, state: Any, masked: bool) -> Any:
    if not isinstance(state, dict):
        return state
    s = dict(state)
    if otype is INTEGRATION and s.get("secrets"):
        s["secrets"] = _SECRET_MARK
    if masked and otype in (INCIDENT, DETECTION):           # evidence and pivots stay out of a masked view
        return touched(otype, s) | {k: s[k] for k in ("id", "title") if k in s}
    return s


def view(ctx: Any, row: dict[str, Any], *, masked: bool = False, full: bool = False) -> dict[str, Any]:
    """A change record as shown to a user. For masked roles the whole record is pseudonymised, including its
    summary, parameters and reasoning; the signature is always checked on the original."""
    out = {k: v for k, v in row.items() if k not in ("before", "after", "seq")}
    out["objects"] = sorted(set(row.get("before") or {}) | set(row.get("after") or {}))
    out["signature_valid"] = verify_change(ctx, row)
    if full:
        diff = []
        for k in out["objects"]:
            otype, _ = split_key(k)
            b, a = (row.get("before") or {}).get(k), (row.get("after") or {}).get(k)
            diff.append({"object": k, "before": _redact_state(otype, touched(otype, b), masked),
                         "after": _redact_state(otype, touched(otype, a), masked)})
        out["diff"] = diff
        out["before"] = {k: _redact_state(split_key(k)[0], v, masked) for k, v in (row.get("before") or {}).items()}
        out["after"] = {k: _redact_state(split_key(k)[0], v, masked) for k, v in (row.get("after") or {}).items()}
    if masked:
        out = {**_mask(ctx, row["tenant_id"], out, row.get("before"), row.get("after")), "masked": True}
    return out
