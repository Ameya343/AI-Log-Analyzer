"""Dashboards and alert rules that ALA creates inside a SIEM: Splunk, Elastic, OpenSearch and Wazuh.

How a deployment works:

1. **plan**: ALA builds the objects the user ticked, reads what is already there and shows, for each, whether it is new,
   changed or untouched. Nothing is written. Something that has the same name but not ALA's mark belongs to somebody else
   and is never overwritten;
2. the user ticks the box; the plan's fingerprint goes along, so that exactly what was shown is what is done;
3. **deploy** runs through the change engine (``ala.changes``): a snapshot of every object before and after, a signed
   record with the reasons, and a rollback that puts the SIEM back as it was. When a write fails half-way, the objects
   already written are put back at once.

The client for each SIEM (``base.Door``) has a fixed list of calls. It can reach dashboards, saved searches, monitors and
rule files with ALA's name in them, and nothing else.
"""
from __future__ import annotations

import io
import logging
import threading
import zipfile
from typing import Any, Callable, Iterable

from ..detect.sigma.convert import NotConvertible
from ..detect.sigma.sources import PRODUCTS, product_of
from .base import Adapter, Choice, Obj, Rendered, SiemError, digest
from .content import ALERT_RULES, CONS, DASHBOARD_IDS, DASHBOARDS, EFFECT, PROS
from .kibana import Elastic
from .opensearch import OpenSearch, Wazuh
from .splunk import Splunk

log = logging.getLogger("ala.siem")

ADAPTERS: dict[str, type[Adapter]] = {"siem.splunk": Splunk, "siem.elastic": Elastic, "siem.opensearch": OpenSearch,
                                      "siem.wazuh": Wazuh}
# where the alerts these dashboards show come from
FEEDS = {"siem.splunk": "splunk_hec", "siem.elastic": "elastic", "siem.opensearch": "opensearch", "siem.wazuh": "wazuh"}
PULLS = {"siem.splunk": "in.splunk", "siem.elastic": "in.elastic", "siem.opensearch": "in.opensearch", "siem.wazuh": "in.wazuh"}
LEVELS = ("low", "medium", "high", "critical")
MAX_RULES = 200
SHARED = ("template/ala-alerts", "rule-file/ala_rules.xml", "decoder-file/ala_decoders.xml")   # serve every organisation

def origin_of(rule: Any) -> str:
    return "custom" if rule.tenants else "community" if rule.pack else "own"


class SiemManager:
    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self._lock = threading.Lock()
        self._open: dict[tuple[str, str], tuple[str, Adapter, threading.RLock]] = {}

    # ------------------------------------------------------------------ connections
    def build(self, kind: str, cfg: dict[str, Any], secrets: dict[str, str], tenant: str) -> Adapter:
        a = ADAPTERS[kind](cfg, secrets, tenant, self.ctx.integrations._client)
        if isinstance(a, Elastic):
            a.attack = self.ctx.attack
        return a

    def adapter(self, tenant: str, row_id: str) -> tuple[dict[str, Any], Adapter, threading.RLock]:
        row = self.ctx.store.get_integration(tenant, row_id)
        if row is None or row["kind"] not in ADAPTERS:
            raise SiemError("this SIEM connection no longer exists")
        if not row["enabled"]:
            raise SiemError("this SIEM connection is switched off")
        for f in ("url", "indexer_url", "manager_url"):          # names can start to point elsewhere
            if row["config"].get(f):
                self.ctx.integrations.check_url(row["config"][f])
        with self._lock:
            now = digest([row["kind"], row["config"], row["secrets"] and str(row["secrets"])])
            hit = self._open.get((tenant, row_id))
            if hit and hit[0] == now:
                return row, hit[1], hit[2]
            if hit:
                hit[1].close()
            a = self.build(row["kind"], row["config"], self.ctx.integrations.secrets(row), tenant)
            lock = threading.RLock()
            self._open[tenant, row_id] = (now, a, lock)
            return row, a, lock

    def close(self) -> None:
        with self._lock:
            for _, a, _ in self._open.values():
                a.close()
            self._open.clear()

    # ------------------------------------------------------------- what ALA has put there
    @staticmethod
    def _key(row_id: str) -> str:
        return f"siem:{row_id}"

    def known(self, tenant: str, row_id: str) -> dict[str, str]:
        """key -> fingerprint of the object as it was right after ALA wrote it"""
        return dict(self.ctx.store.kv_get(tenant, self._key(row_id)) or {})

    def _remember(self, tenant: str, row_id: str, changes: dict[str, dict | None]) -> None:
        known = self.known(tenant, row_id)
        for k, state in changes.items():
            if state is None:
                known.pop(k, None)
            else:
                known[k] = digest(state)[:24]
        self.ctx.store.kv_set(tenant, self._key(row_id), known)

    # --------------------------------------------------------------------- rules
    def _picker(self, tenant: str, choice: Choice) -> Callable[[Callable[[Any], Any]], tuple[list, list, int]]:
        rules, _ = self.ctx.active_rules(tenant)
        lowest = LEVELS.index(choice.min_level)
        fit = [r for r in rules if r.generate and product_of(r) in choice.products and origin_of(r) in choice.origins
               and r.level in LEVELS and LEVELS.index(r.level) >= lowest]
        status = {"stable": 0, "test": 1}
        fit.sort(key=lambda r: (-LEVELS.index(r.level), ("custom", "own", "community").index(origin_of(r)),
                                status.get(r.status, 2), r.id))

        def pick(convert: Callable[[Any], Any]) -> tuple[list, list, int]:
            chosen, skipped = [], []
            for r in fit:
                if len(chosen) >= min(choice.limit, MAX_RULES):
                    break
                try:
                    chosen.append((r, convert(r)))
                except NotConvertible as exc:
                    skipped.append({"id": r.id, "title": r.title, "level": r.level, "reason": str(exc)})
            return chosen, skipped, len(fit)
        return pick

    # ---------------------------------------------------------------------- plan
    def _notes(self, tenant: str, row: dict[str, Any], choice: Choice) -> list[str]:
        out = []
        feed, mine = FEEDS[row["kind"]], row["config"].get("alert_index")
        rows = [r for r in self.ctx.store.list_integrations(tenant, "out.") if r["enabled"] and r["kind"] == f"out.{feed}"]
        fixed = [o for o in self.ctx.settings.outputs if o.type == feed and (not o.tenants or tenant in o.tenants)]
        if (choice.dashboards or choice.alerts) and not rows and not fixed:
            out.append("ALA does not send its alerts to this SIEM yet, so dashboards and alerts stay empty. Add it under "
                       "Integrations > Send alerts to.")
        names = {r["config"].get("index") for r in rows} | {o.index for o in fixed}
        names.discard(None)
        if mine and names and mine not in names:
            out.append(f"ALA writes its alerts to '{', '.join(sorted(names))}', but this connection looks in '{mine}'. "
                       "Correct one of the two.")
        if row["kind"] == "siem.wazuh" and rows and not any(r["config"].get("url") for r in rows) and not fixed:
            out.append("ALA sends its alerts to the Wazuh manager only. The dashboards read them from the indexer: enter the "
                       "indexer's address in that connection too.")
        if choice.rules and any(r["enabled"] for r in self.ctx.store.list_integrations(tenant, PULLS[row["kind"]])):
            out.append("ALA already reads logs from this SIEM and applies the same rules to them. Expect two alerts for one "
                       "event, or leave the detection rules out.")
        return out

    def plan(self, tenant: str, row_id: str, choice: Choice, *, prune: bool = False) -> dict[str, Any]:
        """What a deployment would do. Internal keys start with "_"; :func:`public` leaves them out."""
        row, a, lock = self.adapter(tenant, row_id)
        with lock:
            a.forget()
            if choice.rules or choice.alerts or prune:
                a.prefetch()
            r = a.render(choice, self._picker(tenant, choice))
            known = self.known(tenant, row_id)
            items, write = [], {}
            for o in r.objects:
                old = a.read(o.key)
                status = self._status(a, o, old, known.get(o.key))
                items.append({"key": o.key, "title": o.title, "group": o.group, "status": status, "detail": o.detail})
                if status in ("new", "update", "edited"):
                    write[o.key] = a.merged(o.key, o.state, old)
            wanted = {o.key for o in r.objects} | set(SHARED)
            left = [k for k in dict.fromkeys([*known, *(a.listed() if prune else [])])
                    if k not in wanted and (state := a.read(k)) is not None and a.mark_of(k, state) is not None]
            # charts need the data view as long as one dashboard stays
            left = [k for k in left if not k.startswith("data-view/")]
            if prune:
                for k in left:
                    items.append({"key": k, "title": k.partition("/")[2], "group": "old", "status": "remove", "detail": ""})
                    write[k] = None
            notes = r.notes + self._notes(tenant, row, choice) + (a.overlaps() if choice.alerts else [])
            if any(i["key"] == SHARED[0] and i["status"] == "foreign" for i in items):
                notes.append("The field types for ala-alerts were installed by hand and are left as they are. If charts stay "
                             "empty, compare them with index-template.json in the download.")
            if left and not prune:
                notes.append(f"{len(left)} older object{'s' if len(left) != 1 else ''} from ALA in this SIEM "
                             f"{'are' if len(left) != 1 else 'is'} not in your choice and will stay.")
            before = {k: a.read(k) for k in write}
        sha = digest([[i["key"], i["status"]] for i in items] + [digest(write), digest(before)])
        return {"integration": {"id": row["id"], "name": row["name"], "kind": row["kind"]}, "objects": items,
                "skipped": r.skipped, "notes": notes, "plan_sha": sha, "_write": write, "_before": before,
                "restart": any(k.startswith(("rule-file/", "decoder-file/")) for k in write),
                "counts": {s: sum(1 for i in items if i["status"] == s) for s in ("new", "update", "edited", "same", "foreign",
                                                                                 "remove")},
                "reason": {"effect": EFFECT, "pros": list(PROS[:2] if not choice.rules else PROS),
                           "cons": list(CONS if choice.rules else CONS[2:]), "risk": "medium"}}

    @staticmethod
    def _status(a: Adapter, o: Obj, old: dict[str, Any] | None, known: str | None) -> str:
        if old is None:
            return "new"
        m = a.mark_of(o.key, old)
        if m is None or m[0] != a.slug:
            return "foreign"
        if known and known != digest(old)[:24]:
            return "edited"                         # somebody changed it in the SIEM since ALA wrote it
        return "same" if m[1] == o.digest else "update"

    # ------------------------------------------------------------------- writing
    def apply(self, tenant: str, row_id: str, write: dict[str, dict | None], *, restart: bool,
              before: dict[str, dict | None] | None = None, unchanged: Iterable[str] = ()) -> dict[str, Any]:
        """Writes all or nothing. ``before``: what the user was shown; refuses when that is no longer true.
        ``unchanged``: objects that are in use as they are, so that nobody else removes them."""
        self.ctx.license.require_feature("siem", "deploying rules and alerts to a SIEM")
        row, a, lock = self.adapter(tenant, row_id)
        with lock:
            write = {k: v for k, v in write.items() if v is not None or not self._still_needed(tenant, row, k, write)}
            before = before and {k: before.get(k) for k in write}
            a.forget()
            a.prefetch()
            now = {k: a.read(k) for k in write}
            if before is not None and digest(now) != digest(before):
                raise SiemError("somebody changed these objects in the SIEM a moment ago; nothing was written")
            before = now
            done: list[str] = []
            try:
                # deletions last: a dashboard goes before the data view it uses
                for k in sorted(write, key=lambda k: (write[k] is None, k.startswith("data-view/") == (write[k] is None))):
                    done.append(k)
                    a.write(k, write[k])
                a.prefetch()
                written = {k: a.read(k) for k in write}
                gone = [k for k in write if (written[k] is None) != (write[k] is None)]
                if gone:
                    raise SiemError(f"{a.product} said yes, but the result is not there ({', '.join(gone[:3])})")
                files = any(k.startswith(("rule-file/", "decoder-file/")) for k in write)
                notes = a.finish(restart) if files else []        # last: a restarting manager answers nothing
            except SiemError as exc:
                stuck = []
                a.forget()
                for k in reversed(done):
                    try:
                        if a.read(k) != before[k]:
                            a.write(k, before[k])
                    except SiemError:
                        stuck.append(k)
                a.forget()
                raise SiemError(f"{exc}. " + ("Nothing was left behind: what was already written has been put back."
                                              if not stuck else "These could not be put back: " + ", ".join(stuck[:5]))) from exc
            if any(v is not None for v in write.values()):
                written |= {k: a.read(k) for k in unchanged}
            elif write:                               # taken away: the shared files now belong to the others only
                written |= dict.fromkeys(SHARED[1:])
            self._remember(tenant, row_id, written)
        return {"written": sum(v is not None for v in write.values()), "removed": sum(v is None for v in write.values()),
                "notes": notes}

    def _still_needed(self, tenant: str, row: dict[str, Any], key: str, write: dict[str, dict | None]) -> bool:
        """Objects that others build on are not deleted with the change that happened to create them."""
        if key == SHARED[0]:                          # alerts keep arriving and need their field types
            return True
        if key in SHARED:
            return self._used_elsewhere(tenant, row, key)
        return key.startswith("data-view/") and any(
            k.startswith("dashboard/") and write.get(k, True) is not None for k in self.known(tenant, row["id"]))

    def removable(self, tenant: str, row_id: str) -> tuple[list[str], list[str]]:
        """(keys of everything ALA made in this SIEM, notes)"""
        row, a, lock = self.adapter(tenant, row_id)
        with lock:
            a.forget()
            keys = list(dict.fromkeys([*self.known(tenant, row_id), *a.listed(), *a.fixed()]))
            out, kept = [], []
            for k in keys:
                state = a.read(k)
                if state is None or a.mark_of(k, state) is None:
                    continue
                if k == SHARED[0] or (k in SHARED and self._used_elsewhere(tenant, row, k)):
                    kept.append(k)
                else:
                    out.append(k)
        notes = ["The field types for ALA's alerts stay, because the alerts that keep arriving need them."] \
            if SHARED[0] in kept else []
        if any(k != SHARED[0] for k in kept):
            notes.append("The rules for ALA's alerts stay in the Wazuh manager, because another organisation uses them.")
        return out, notes

    def _used_elsewhere(self, tenant: str, row: dict[str, Any], key: str) -> bool:
        for t in self.ctx.store.list_tenants():
            for r in self.ctx.store.list_integrations(t["id"], row["kind"]):
                if (t["id"], r["id"]) != (tenant, row["id"]) and key in self.known(t["id"], r["id"]):
                    return True
        return False

    # ---------------------------------------------------------- one object, for snapshots
    def load(self, tenant: str, oid: str) -> dict[str, Any] | None:
        row_id, _, key = oid.partition("/")
        _, a, lock = self.adapter(tenant, row_id)
        with lock:
            return a.read(key)

    def reload(self, tenant: str, row_id: str) -> None:
        """Before a rollback, ask the SIEM again rather than trust what was read a while ago."""
        _, a, lock = self.adapter(tenant, row_id)
        with lock:
            a.forget()
            a.prefetch()

    def restore(self, tenant: str, oid: str, state: dict[str, Any] | None) -> None:
        row_id, _, key = oid.partition("/")
        _, a, lock = self.adapter(tenant, row_id)
        with lock:
            a.write(key, state)
            self._remember(tenant, row_id, {key: a.read(key)})

    # ------------------------------------------------------------------ download
    def package(self, tenant: str, kind: str, row_id: str | None, choice: Choice) -> tuple[str, bytes]:
        """The same content as files, for a SIEM that ALA may not write to. Nothing is asked over the network."""
        row = self.ctx.store.get_integration(tenant, row_id) if row_id else None
        if kind not in ADAPTERS or (row_id and (row is None or row["kind"] != kind)):
            raise SiemError("this SIEM connection no longer exists")
        nowhere = {"url": "https://localhost", "indexer_url": "https://localhost"}
        cfg = {**(row["config"] if row else {}), **nowhere}
        cfg.pop("manager_url", None)
        a = self.build(kind, cfg, {}, tenant)
        try:
            r = a.render(choice, self._picker(tenant, choice))
            files = a.package(r)
        finally:
            a.close()
        if choice.rules:
            files["RULES.txt"] = rules_notice(r).encode()
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in files.items():
                info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, data)
        return f"ala-{kind.split('.')[1]}-{a.slug}.zip", out.getvalue()

    def options(self) -> dict[str, Any]:
        return {"dashboards": [{"id": d.id, "title": d.title, "description": d.description, "panels": len(d.panels)}
                               for d in DASHBOARDS],
                "alerts": [{"id": x.id, "title": x.title, "description": x.description} for x in ALERT_RULES],
                "products": [{"id": k, "title": v} for k, v in PRODUCTS.items()], "levels": list(LEVELS[1:]),
                "max_rules": MAX_RULES}


def rules_notice(r: Rendered) -> str:
    lines = ["Detection rules in this package and where they come from.", "",
             "Rules that name an author come from the Sigma community and are used under the Detection Rule License 1.1:",
             "https://github.com/SigmaHQ/Detection-Rule-License", ""]
    lines += [f"{x.title} ({x.id})" + (f", by {x.author}, {x.path}" if x.pack else ", ALA") for x in r.rules]
    if r.skipped:
        lines += ["", "Left out:"] + [f"{s['title']} ({s['id']}): {s['reason']}" for s in r.skipped]
    return "\n".join(lines) + "\n"


def public(plan: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in plan.items() if not k.startswith("_")}
    reasons: dict[str, int] = {}
    for s in plan["skipped"]:
        reasons[s["reason"]] = reasons.get(s["reason"], 0) + 1
    out["skipped_reasons"] = [{"reason": k, "count": v} for k, v in sorted(reasons.items(), key=lambda x: -x[1])]
    return out


def choice_of(m: Any) -> Choice:
    return Choice(tuple(d for d in DASHBOARD_IDS if d in m.dashboards), m.alerts, m.rules, tuple(m.products), tuple(m.origins),
                  m.min_level, m.limit)


__all__ = ["ADAPTERS", "Choice", "SiemError", "SiemManager", "choice_of", "public"]
