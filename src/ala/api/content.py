"""Detection content: every ATT&CK technique with its rules and MITRE's own guidance, and the searchable rule list."""
from __future__ import annotations

from typing import Any, Literal

import yaml
from fastapi import Depends, FastAPI, HTTPException, Query

from ..mitre.coverage import coverage, navigator_layer
from ..mitre.guidance import load_guidance
from .auth import Principal, require

ORIGINS = {"builtin": "ALA", "community": "Community", "yours": "Yours"}


def origin(rule: Any) -> str:
    return "yours" if rule.tenants is not None else "community" if rule.pack else "builtin"


def install(app: FastAPI, ctx: Any) -> None:
    def guidance() -> dict[str, Any]:
        return load_guidance(ctx.attack.release, str(ctx.data_dir / "attack"))

    def row(tenant: str, r: Any) -> dict[str, Any]:
        corr = getattr(r, "type", None) if not hasattr(r, "logsource") else None
        return {"id": r.local_id or r.id, "title": r.title, "level": r.level, "techniques": r.techniques, "tactics": r.tactics,
                **({"correlation": corr, "generates_alerts": True} if corr else
                   {"logsource": r.logsource, "status": r.status, "generates_alerts": r.generate}),
                "custom": r.tenants is not None, "origin": origin(r), "author": r.author if r.pack else "",
                "note": r.ala.get("note", ""), "disabled": ctx.rule_is_disabled(tenant, r)}

    def everything(tenant: str) -> list[Any]:
        rules, corrs = ctx.visible_rules(tenant)
        return [*rules, *corrs]

    # -------------------------------------------------------------- ATT&CK
    @app.get("/api/v1/attack/coverage")
    def attack_coverage(p: Principal = Depends(require("attack:read"))) -> dict[str, Any]:
        rules, corrs = ctx.active_rules(p.tenant_id)      # never count another organisation's patterns
        return coverage(ctx.attack, rules, corrs, ctx.store.list_detections(p.tenant_id, limit=1000), guidance())

    @app.get("/api/v1/attack/navigator")
    def attack_navigator(p: Principal = Depends(require("attack:read"))) -> dict[str, Any]:
        rules, corrs = ctx.active_rules(p.tenant_id)
        return navigator_layer(ctx.attack, coverage(ctx.attack, rules, corrs, ctx.store.list_detections(p.tenant_id, limit=1000)))

    @app.get("/api/v1/attack/techniques/{technique_id}")
    def attack_technique(technique_id: str, p: Principal = Depends(require("attack:read"))) -> dict[str, Any]:
        """One technique: the rules that detect it, what MITRE says to look for, and what was seen."""
        tid = ctx.attack.resolve(technique_id[:12])
        if tid is None:
            raise HTTPException(404, "not a technique of the active ATT&CK release")
        info, guide = ctx.attack.techniques[tid], guidance()
        rules = [row(p.tenant_id, r) for r in everything(p.tenant_id) if tid in r.techniques]
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        rules.sort(key=lambda r: (r["disabled"], rank.get(r["level"], 4), r["origin"] != "builtin", r["title"]))
        dets = [d for d in ctx.store.list_detections(p.tenant_id, limit=1000) if tid in d.techniques]
        return {"id": tid, "name": ctx.attack.technique_name(tid), "tactics": [
                    {"id": t, "name": ctx.attack.tactic_name(t)} for t in info["tactics"]],
                "platforms": info["platforms"], "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                "requested": technique_id.upper()[:12],
                "subtechniques": [{"id": t, "name": i["name"]} for t, i in ctx.attack.techniques.items()
                                  if i["sub"] and t.split(".")[0] == tid],
                "outside": info["platforms"] == ["PRE"], "rules": rules[:200], "rules_total": len(rules),
                "detections": len(dets), "latest_detection": max((d.last_seen for d in dets), default=None),
                "guidance": {"release": guide["release"], "notice": guide["notice"],
                             "strategies": guide["techniques"].get(tid, [])}}

    # --------------------------------------------------------------- rules
    @app.get("/api/v1/rules")
    def rules(p: Principal = Depends(require("rules:read"))) -> list[dict[str, Any]]:
        return [row(p.tenant_id, r) for r in everything(p.tenant_id)]

    @app.get("/api/v1/rules/search")
    def rules_search(q: str = Query(default="", max_length=200), origin_: Literal["", "builtin", "community", "yours"] = Query(
            default="", alias="origin"), level: Literal["", "critical", "high", "medium", "low", "informational"] = "",
            state: Literal["", "on", "off"] = "", limit: int = Query(default=100, ge=1, le=500),
            offset: int = Query(default=0, ge=0, le=100_000),
            p: Principal = Depends(require("rules:read"))) -> dict[str, Any]:
        rows = [row(p.tenant_id, r) for r in everything(p.tenant_id)]
        counts = {k: sum(r["origin"] == k for r in rows) for k in ORIGINS}
        words = q.lower().split()

        def fits(r: dict[str, Any]) -> bool:
            text = " ".join([r["id"], r["title"], *r["techniques"], *r["tactics"], r["author"],
                             *map(str, (r.get("logsource") or {}).values())]).lower()
            return ((not origin_ or r["origin"] == origin_) and (not level or r["level"] == level)
                    and (not state or (state == "off") == r["disabled"]) and all(w in text for w in words))
        found = [r for r in rows if fits(r)]
        return {"total": len(found), "all": len(rows), "origins": counts, "off": sum(r["disabled"] for r in rows),
                "rows": found[offset:offset + limit]}

    @app.get("/api/v1/rules/{rule_id}/details")
    def rule_details(rule_id: str, p: Principal = Depends(require("rules:read"))) -> dict[str, Any]:
        r = next((x for x in everything(p.tenant_id) if rule_id in (x.id, x.local_id)), None)
        if r is None:
            raise HTTPException(404, "rule not found")
        out = {**row(p.tenant_id, r), "description": getattr(r, "description", "") or "",
               "falsepositives": getattr(r, "falsepositives", []) or [], "references": getattr(r, "references", []) or [],
               "yaml": yaml.safe_dump(getattr(r, "raw", None) or {}, sort_keys=False, allow_unicode=True, width=110)}
        if r.pack:
            from ..detect.sigma.pack import credit
            out["credit"] = credit(r)
        return out
