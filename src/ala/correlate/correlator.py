"""Stage C: threshold, suppression, de-duplication, incident building and scoring (FR-COR-1..5)."""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable

from ..config import PipelineConfig
from ..enrich.assets import AssetInventory
from ..enrich.identity import IdentityResolver
from ..explain.builder import build_explanation, incident_explanation, leading, merge_explanations, strength
from ..mitre.attack import AttackDB
from ..schema.models import Candidate, Detection, Incident, severity_for
from ..detect.scoring import combine_components
from ..util.ids import stable_id
from ..util.net import is_internal
from ..util.timeutil import parse_time, to_iso, utcnow
from .killchain import incident_score, ordered_stages
from .pivots import build_pivots

log = logging.getLogger("ala.correlate")

FAMILY_TITLES = {
    "auth_src": "Anomalous authentication activity from {v}", "auth_user": "Unusual logon behaviour for {v}",
    "process": "Unusual process activity on {v}", "dns_domain": "Suspicious DNS activity for {v}",
    "dns_host": "Unusual DNS lookups from {v}", "network": "Unusual network activity from {v}",
    "cloud": "Unusual cloud API activity by {v}",
}
JOINABLE = ("user", "host", "ip", "process", "session", "cloud_identity", "domain")
# More than this many values of one entity type on a single detection marks them as targets (fan-out).
FAN_OUT_MAX = 3
# Built-in and default account names exist on every system; the same name on two systems is not the
# same identity, so they never join incidents on their own (host, IP or cloud identity still can).
GENERIC_ACCOUNTS = frozenset({
    "root", "admin", "administrator", "guest", "test", "user", "ubuntu", "ec2-user", "centos", "pi", "git",
    "oracle", "postgres", "mysql", "www-data", "nobody", "daemon", "ftp", "support", "default"})
MAX_EVIDENCE = 20


@dataclass
class CorrelateResult:
    detections: list[tuple[Detection, bool, int]] = field(default_factory=list)   # (detection, is_new, prev_score)
    incidents: list[tuple[Incident, bool, int]] = field(default_factory=list)
    suppressed: int = 0
    context_dropped: int = 0


class Correlator:
    def __init__(self, store, attack: AttackDB, cfg: PipelineConfig | None = None, *,  # noqa: ANN001
                 assets: AssetInventory | None = None, identities: IdentityResolver | None = None,
                 keys=None, threshold_for: Callable[[str], int] | None = None) -> None:  # noqa: ANN001
        self.store = store
        self.attack = attack
        self.cfg = cfg or PipelineConfig()
        self.assets = assets or AssetInventory()
        self.identities = identities or IdentityResolver()
        self.keys = keys
        self.threshold_for = threshold_for or (lambda tenant: self.cfg.alert_threshold)
        self._open: dict[tuple, Detection] = {}
        self._supp: dict[str, tuple[float, list[dict]]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ public
    def process(self, candidates: list[Candidate]) -> CorrelateResult:
        res = CorrelateResult()
        with self._lock:
            for cand in sorted(candidates, key=lambda c: (c.ts, c.event_id)):
                try:
                    self._one(cand, res)
                except Exception:  # noqa: BLE001 - one bad candidate must not stop correlation
                    log.exception("correlation failed for candidate %s", cand.event_id)
        return res

    # ----------------------------------------------------------------- helpers
    def _suppressions(self, tenant: str) -> list[dict]:
        cached = self._supp.get(tenant)
        if cached and time.monotonic() - cached[0] < 60:
            return cached[1]
        rows = self.store.active_suppressions(tenant)
        self._supp[tenant] = (time.monotonic(), rows)
        return rows

    def invalidate_suppressions(self, tenant: str) -> None:
        self._supp.pop(tenant, None)

    def _suppressed(self, cand: Candidate) -> dict | None:
        rule_ids = {h["rule_id"] for h in cand.rule_hits}
        for s in self._suppressions(cand.tenant):
            if s.get("entity_type") and (s["entity_type"] != cand.entity_type
                                         or str(s.get("entity_value")) != cand.entity_value):
                continue
            if s.get("technique") and s["technique"] not in cand.techniques:
                continue
            if s.get("rule_id") and s["rule_id"] not in rule_ids:
                continue
            return s
        return None

    @staticmethod
    def _tech_key(cand: Candidate) -> str:
        return cand.techniques[0] if cand.techniques else cand.family

    def _find_open(self, key: tuple, ts: str, window: timedelta) -> Detection | None:
        tenant, etype, evalue, tech = key
        since = to_iso(parse_time(ts) - window)
        for d in self.store.find_open_detections(tenant, etype, evalue, since):
            if d.entity_value == evalue and (d.dedupe_key or (d.techniques[0] if d.techniques else d.family)) == tech:
                return d
        return None

    def _title(self, cand: Candidate) -> str:
        if cand.rule_hits:
            return str(max(cand.rule_hits, key=strength).get("title"))
        return FAMILY_TITLES.get(cand.family, "Suspicious activity involving {v}").format(v=cand.entity_value)

    def _ctx(self, cand: Candidate) -> dict[str, Any]:
        ctx = dict((cand.ml or {}).get("context") or {})
        ev = cand.event_summary
        ctx.setdefault("src_ip", ev.get("src_ip"))
        ctx.setdefault("user", ev.get("user"))
        ctx.setdefault("host", ev.get("host"))
        return ctx

    def _evidence_ids(self, cand: Candidate) -> list[str]:
        ids = [cand.event_id]
        for h in cand.rule_hits:
            ids.extend(h.get("event_ids") or [])
        return list(dict.fromkeys(i for i in ids if i))

    # ------------------------------------------------------------- detections
    def _one(self, cand: Candidate, res: CorrelateResult) -> None:
        context_only = bool(cand.pivots.get("context_only"))
        supp = self._suppressed(cand)
        if supp:
            res.suppressed += 1
            return
        tenant = cand.tenant
        key = (tenant, cand.entity_type, cand.entity_value, self._tech_key(cand))
        window = timedelta(minutes=self.cfg.dedupe_window_minutes)
        now_iso = to_iso(utcnow())
        det = self._open.get(key)
        if det is not None:
            fresh = self.store.get_detection(tenant, det.id)
            if fresh is None or fresh.status != "open":
                det = None
            else:
                det = fresh
        else:
            # cache miss: after a restart, a cache reset or a partition hand-over the detection
            # may already exist in the store; reuse it instead of opening a duplicate
            det = self._find_open(key, cand.ts, window)
        if det is not None and parse_time(cand.ts) - parse_time(det.last_seen) > window:
            det = None
        evidence_ids = self._evidence_ids(cand)
        if det is None:
            if context_only and not self._open_incidents_for(cand):
                res.context_dropped += 1
                return
            explanation = build_explanation(cand.rule_hits, cand.ml, evidence_ids, self._ctx(cand))
            det = Detection(
                id=stable_id(tenant, cand.entity_type, cand.entity_value, self._tech_key(cand), cand.event_id,
                             prefix="det-", length=20),
                tenant=tenant, created_at=now_iso, updated_at=now_iso, first_seen=cand.ts, last_seen=cand.ts,
                entity_type=cand.entity_type, entity_value=cand.entity_value, family=cand.family, score=cand.score,
                severity=severity_for(cand.score), title=self._title(cand), components=dict(cand.components),
                floor=cand.floor, rule_ids=[h["rule_id"] for h in cand.rule_hits], techniques=list(cand.techniques),
                tactics=list(cand.tactics), event_ids=evidence_ids[: self.cfg.max_evidence_per_detection],
                explanation=explanation, entities={k: list(v) for k, v in cand.entities.items()},
                labels=list(cand.labels), model=(cand.ml or {}).get("model"), evidence=[cand.event_summary],
                status="open", core_entities={k: list(v) for k, v in (cand.core_entities or {}).items()},
                dedupe_key=self._tech_key(cand))
            core = det.core_entities.setdefault(cand.entity_type, [])
            if cand.entity_value not in core and cand.entity_value not in ("unknown", "?"):
                core.append(cand.entity_value)
            if context_only:
                det.labels = sorted(set(det.labels) | {"context"})
            is_new, prev = True, 0
        else:
            is_new, prev = False, det.score
            det.count += 1
            det.last_seen = max(det.last_seen, cand.ts)
            det.first_seen = min(det.first_seen, cand.ts)
            det.updated_at = now_iso
            for k, v in cand.components.items():
                det.components[k] = max(det.components.get(k, 0), v)
            det.floor = max(det.floor, cand.floor)
            det.score = combine_components(det.components, det.floor)
            det.severity = severity_for(det.score)
            for h in cand.rule_hits:
                if h["rule_id"] not in det.rule_ids:
                    det.rule_ids.append(h["rule_id"])
            det.techniques, det.tactics = self.attack.normalize(det.techniques + cand.techniques,
                                                                det.tactics + cand.tactics)
            det.event_ids = list(dict.fromkeys(det.event_ids + evidence_ids))[: self.cfg.max_evidence_per_detection]
            det.explanation = merge_explanations(det.explanation, build_explanation(
                cand.rule_hits, cand.ml, evidence_ids, self._ctx(cand)))
            for target, source in ((det.entities, cand.entities), (det.core_entities, cand.core_entities or {})):
                for k, vals in source.items():
                    cur = target.setdefault(k, [])
                    for v in vals:
                        if v not in cur and len(cur) < 50:
                            cur.append(v)
            det.labels = sorted(set(det.labels) | set(cand.labels))
            if not context_only and "context" in det.labels:
                det.labels.remove("context")
            if len(det.evidence) < MAX_EVIDENCE:
                det.evidence.append(cand.event_summary)
            if cand.ml and cand.ml.get("model"):
                det.model = cand.ml["model"]
            if det.explanation.get("rule_reasons"):         # the strongest rule of all names the alert
                det.title = str(det.explanation["rule_reasons"][0]["title"])
        det.pivots = build_pivots(det.entity_type, det.entity_value, det.first_seen, det.last_seen, det.evidence)
        self._open[key] = det
        if len(self._open) > 100_000:
            self._open.clear()
        inc, inc_new, inc_prev = self._attach(det, cand)
        if inc is not None:
            det.incident_id = inc.id
        self._sign(det)
        self.store.upsert_detection(det)
        self.store.pin_events(tenant, det.event_ids)
        res.detections.append((det, is_new, prev))
        if inc is not None:
            res.incidents.append((inc, inc_new, inc_prev))

    # --------------------------------------------------------------- incidents
    @staticmethod
    def _fan_out_types(entities: dict[str, list[str]], det_entity_type: str) -> set[str]:
        """Entity types with many values on one detection are its targets (sprayed users, scanned hosts,
        DGA domains), not the actor. They describe the attack but must not join it to other incidents."""
        return {k for k, vals in entities.items() if k != det_entity_type and len(vals) > FAN_OUT_MAX}

    def _join_keys(self, tenant: str, entities: dict[str, list[str]], det_entity_type: str,
                   det_family: str, context: bool = False) -> list[str]:
        keys = []
        fan_out = self._fan_out_types(entities, det_entity_type)
        for etype in JOINABLE:
            if etype in fan_out:
                continue
            if context and etype in ("ip", "domain") and det_entity_type != etype:
                continue        # a whole office shares one address: ordinary work joins through the person or machine
            for v in entities.get(etype, []):
                if etype == "domain" and det_entity_type != "domain" and det_family not in ("dns_domain", "dns_host"):
                    continue
                if self._joinable(etype, v):
                    keys.append(f"{etype}:{str(v).lower()}")
        return keys

    def _joinable(self, etype: str, v: Any) -> bool:
        """Static hub/noise filter: domain controllers, DNS servers, SYSTEM-like accounts never join incidents."""
        if v in (None, "", "unknown", "?") or etype not in JOINABLE:
            return False
        if etype == "user" and (self.identities.is_noisy(v) or str(v).lower() in GENERIC_ACCOUNTS):
            return False
        if etype == "host" and self.assets.is_hub(v, None):
            return False
        if etype == "ip" and (self.assets.is_hub(None, v) or str(v).startswith("127.")):
            return False
        return True

    def _open_incidents_for(self, cand: Candidate) -> list[Incident]:
        core = dict(cand.core_entities or cand.entities)
        core.setdefault(cand.entity_type, [])
        if cand.entity_value not in core[cand.entity_type]:
            core[cand.entity_type] = core[cand.entity_type] + [cand.entity_value]
        keys = self._join_keys(cand.tenant, core, cand.entity_type, cand.family, context=True)
        since = to_iso(parse_time(cand.ts) - timedelta(hours=self.cfg.incident_window_hours))
        return self._started(cand.tenant, self._filter_hubs(cand.tenant, keys, since), keys, cand.ts)

    def _started(self, tenant: str, incs: list[Incident], keys: list[str], ts: str) -> list[Incident]:
        """Context belongs to an incident only once an alert about the same person or machine opened it. Events that
        are read again after a crash therefore give the same incidents as the first time."""
        wanted, out = set(keys), []
        for inc in incs:
            for d in self.store.get_detections(tenant, inc.detection_ids):
                if "context" not in d.labels and d.first_seen <= ts and wanted & set(
                        self._join_keys(tenant, d.core_entities or d.entities, d.entity_type, d.family)):
                    out.append(inc)
                    break
        return out

    def _filter_hubs(self, tenant: str, keys: list[str], since: str) -> list[Incident]:
        found: dict[str, Incident] = {}
        for k in keys:
            incs = self.store.find_open_incidents(tenant, [k], since)
            if len(incs) > self.cfg.hub_incident_threshold:
                continue  # dynamic hub: this entity already appears in too many incidents to join on
            for i in incs:
                found[i.id] = i
        return list(found.values())

    def _attach(self, det: Detection, cand: Candidate) -> tuple[Incident | None, bool, int]:
        tenant = det.tenant
        keys = self._join_keys(tenant, det.core_entities or det.entities, det.entity_type, det.family,
                               context="context" in det.labels)
        since = to_iso(parse_time(det.first_seen) - timedelta(hours=self.cfg.incident_window_hours))
        incs = self._filter_hubs(tenant, keys, since)
        if "context" in det.labels:
            incs = self._started(tenant, incs, keys, cand.ts)
        if det.incident_id:
            current = self.store.get_incident(tenant, det.incident_id)
            if current and current.status == "open" and current.id not in {i.id for i in incs}:
                incs.append(current)
        context_only = "context" in det.labels
        now_iso = to_iso(utcnow())
        if not incs:
            if context_only:
                return None, False, 0
            first = parse_time(det.first_seen)
            inc = Incident(id=f"inc-{first.strftime('%Y%m%d')}-{stable_id(tenant, det.id, length=8)}",
                           tenant=tenant, created_at=now_iso, updated_at=now_iso, first_seen=det.first_seen,
                           last_seen=det.last_seen, status="open")
            is_new, prev = True, 0
        else:
            incs.sort(key=lambda i: (i.created_at, i.id))
            inc = incs[0]
            is_new, prev = False, inc.score
            for other in incs[1:]:  # detection bridges incidents: merge them (order-independent grouping)
                for did in other.detection_ids:
                    if did not in inc.detection_ids:
                        inc.detection_ids.append(did)
                other.status, other.merged_into, other.updated_at = "merged", inc.id, now_iso
                self.store.upsert_incident(other)
                for d in self.store.get_detections(tenant, other.detection_ids):
                    d.incident_id = inc.id
                    self.store.upsert_detection(d)
        if det.id not in inc.detection_ids:
            inc.detection_ids.append(det.id)
        det.incident_id = inc.id
        self._recompute(inc, extra=det)
        self.store.upsert_incident(inc)
        return inc, is_new, prev

    def _asset_criticality(self, inc: Incident) -> float:
        crit = 0.0
        for h in inc.entities.get("host", []):
            e = self.assets.lookup(h, None)
            if e:
                crit = max(crit, e["criticality"])
        for ip in inc.entities.get("ip", []):
            if is_internal(ip):
                e = self.assets.lookup(None, ip)
                if e:
                    crit = max(crit, e["criticality"])
        return crit

    def _recompute(self, inc: Incident, extra: Detection | None = None) -> None:
        dets = {d.id: d for d in self.store.get_detections(inc.tenant, inc.detection_ids)}
        if extra is not None:
            dets[extra.id] = extra
        dlist = [dets[i] for i in inc.detection_ids if i in dets]
        if not dlist:
            return
        ents: dict[str, list[str]] = {}
        core: dict[str, list[str]] = {}
        for d in dlist:
            d_core = d.core_entities or d.entities
            fan_out = self._fan_out_types(d_core, d.entity_type)
            for target, source in ((ents, d.entities), (core, {k: v for k, v in d_core.items() if k not in fan_out})):
                for k, vals in source.items():
                    cur = target.setdefault(k, [])
                    for v in vals:
                        if v not in cur and len(cur) < 100:
                            cur.append(v)
        inc.entities = ents
        inc.core_entities = {k: [v for v in vals if self._joinable(k, v)] for k, vals in core.items()}
        real = [d for d in dlist if "context" not in d.labels] or dlist
        inc.first_seen = min(d.first_seen for d in dlist)
        inc.last_seen = max(d.last_seen for d in real)      # ordinary work afterwards must not keep it open for ever
        inc.updated_at = to_iso(utcnow())
        techs: list[str] = []
        tacs: list[str] = []
        for d in dlist:
            techs += d.techniques
            tacs += d.tactics
        inc.techniques, inc.tactics = self.attack.normalize(techs, tacs)
        n_ordered, n_distinct, stages = ordered_stages(dlist, self.attack)
        inc.stage_order = stages
        score, breakdown = incident_score([d.score for d in real], n_ordered, n_distinct,
                                          self._asset_criticality(inc), w_stage=self.cfg.w_stage,
                                          w_unordered=self.cfg.w_unordered_stage, w_asset=self.cfg.w_asset)
        inc.score = score
        inc.score_breakdown = breakdown
        inc.severity = severity_for(score)
        top = leading(real)
        others = len(dlist) - 1
        inc.title = top.title + (f" (+{others} related detection{'s' if others > 1 else ''})" if others else "")
        names = {t["shortname"]: t["name"] for t in self.attack.tactics}
        inc.explanation = incident_explanation(dlist, stages, names, top)      # the text must be about what the title names
        inc.summary = inc.explanation.get("summary", "")
        self._sign(inc)

    def _sign(self, obj: Detection | Incident) -> None:
        if self.keys is None:
            return
        obj.signature = None
        obj.signature = self.keys.sign(obj.tenant, obj.to_dict())

    def recompute_incident(self, tenant: str, inc_id: str) -> Incident | None:
        inc = self.store.get_incident(tenant, inc_id)
        if inc is None:
            return None
        with self._lock:
            self._recompute(inc)
            self.store.upsert_incident(inc)
        return inc
