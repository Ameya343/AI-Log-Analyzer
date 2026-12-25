"""REST routes behind the GUI's orchestrator console: assistant, suggestions, recorded changes and rollback,
integrations, attack patterns, ATT&CK releases, orchestrator status and the live event stream."""
from __future__ import annotations

import asyncio
import io
import json
import time
from typing import Any, Literal

from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from .. import changes
from ..store.db import days_ago
from ..util.jsonutil import dumps
from ..util.timeutil import to_iso, utcnow
from .auth import Principal, require, still_valid

STREAM_SECONDS = 3600.0       # an event-stream connection lasts at most this long; the browser then reconnects
STREAM_POLL_SECONDS = 3.0
STREAM_STATUS_SECONDS = 15.0
MITRE_ENTERPRISE_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
                        "enterprise-attack/enterprise-attack.json")


class AskBody(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    thread_id: str | None = Field(default=None, max_length=40)
    mode: Literal["auto", "rules", "llm"] = "auto"


class ApplyBody(BaseModel):
    acknowledged: bool = False
    note: str = Field(default="", max_length=1000)


class RollbackBody(BaseModel):
    acknowledged: bool = False
    reason: str = Field(min_length=3, max_length=2000)


class IntegrationBody(BaseModel):
    kind: str = Field(min_length=3, max_length=48)
    name: str = Field(min_length=1, max_length=120)
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True


class EnabledBody(BaseModel):
    enabled: bool


class PatternBody(BaseModel):
    yaml: str = Field(min_length=1, max_length=200_000)
    status: Literal["draft", "enabled", "disabled"] = "draft"


class PatternCheckBody(BaseModel):
    yaml: str = Field(min_length=1, max_length=200_000)
    limit: int = Field(default=5000, ge=1, le=20_000)


class PatternStatusBody(BaseModel):
    status: Literal["draft", "enabled", "disabled"]


class DraftBody(BaseModel):
    description: str = Field(min_length=10, max_length=2000)


class AgentFile(BaseModel):
    path: str = Field(max_length=1024)
    source_type: str = Field(max_length=40)
    offset: int = Field(ge=0)
    error: str | None = Field(default=None, max_length=300)


class HeartbeatBody(BaseModel):
    """Sent by an endpoint agent (clients/go/ala-agent) every interval_s seconds."""
    agent: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    hostname: str = Field(max_length=255)
    os: str = Field(max_length=40)
    arch: str = Field(default="", max_length=20)
    version: str = Field(max_length=40)
    interval_s: int = Field(ge=5, le=86400)
    started_at: str = Field(max_length=40)
    shipped_lines: int = Field(ge=0)
    shipped_batches: int = Field(ge=0)
    rejected_batches: int = Field(default=0, ge=0)
    send_errors: int = Field(ge=0)
    spool_files: int = Field(ge=0)
    spool_bytes: int = Field(ge=0)
    dropped_lines: int = Field(default=0, ge=0)
    files: list[AgentFile] = Field(default_factory=list, max_length=128)
    listeners: list[str] = Field(default_factory=list, max_length=16)


def agent_state(row: dict, now: Any) -> str:
    from ..util.timeutil import try_parse_time
    last = try_parse_time(row["last_received_at"]) if row.get("last_received_at") else None
    if last is None:
        return "unknown"
    age = (now - last).total_seconds()
    interval = row.get("expected_interval_s") or 60
    return "ok" if age <= 2 * interval else "late" if age <= 5 * interval else "silent"


def _err(exc: Exception) -> HTTPException:
    from ..detect.patterns import PatternError
    from ..integrations import IntegrationError
    from ..siem import SiemError
    if isinstance(exc, changes.ChangeError):
        detail: Any = str(exc) if exc.details is None else {"message": str(exc), "details": exc.details}
        return HTTPException(exc.status, detail)
    if isinstance(exc, PatternError):
        return HTTPException(400, {"message": str(exc), "details": exc.problems})
    if isinstance(exc, (IntegrationError, SiemError)):
        return HTTPException(400, str(exc))
    raise exc


def perform(ctx: Any, p: Principal, action: str, params: dict[str, Any], *, reason: dict[str, Any] | None = None) \
        -> tuple[dict, dict]:
    try:
        return changes.perform(ctx, p, action, params, origin="manual", reason=reason)
    except Exception as exc:  # noqa: BLE001 - mapped to HTTP errors, anything else re-raised
        raise _err(exc) from exc


def register(app: FastAPI, ctx: Any) -> None:
    from ..assistant import Assistant
    if not hasattr(ctx, "assistant"):
        ctx.assistant = Assistant(ctx)

    # ------------------------------------------------------------ assistant
    @app.post("/api/v1/assistant/ask")
    async def assistant_ask(body: AskBody, p: Principal = Depends(require("assistant:use"))) -> dict[str, Any]:
        try:
            return await run_in_threadpool(ctx.assistant.ask, p, body.question, body.thread_id, body.mode)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/v1/assistant/threads")
    def assistant_threads(p: Principal = Depends(require("assistant:use"))) -> list[dict[str, Any]]:
        return ctx.store.list_threads(p.tenant_id, p.username)

    @app.get("/api/v1/assistant/threads/{thread_id}")
    def assistant_thread(thread_id: str, p: Principal = Depends(require("assistant:use"))) -> list[dict[str, Any]]:
        msgs = ctx.store.thread_messages(p.tenant_id, thread_id[:40], p.username)
        if not msgs:
            raise HTTPException(404, "thread not found")
        sugg = {s["id"]: s for s in ctx.store.list_suggestions(p.tenant_id, p.username, limit=500)
                if s.get("thread_id") == thread_id}
        for m in msgs:       # show suggestions with their current status, not the status when first shown
            c = m.get("content") or {}
            if isinstance(c.get("suggestions"), list):
                c["suggestions"] = [{**s, **({"status": sugg[s["id"]]["status"], "change_id": sugg[s["id"]]["change_id"]}
                                             if s.get("id") in sugg else {})} for s in c["suggestions"]]
        return [{"role": m["role"], "content": m["content"], "created_at": m["created_at"]} for m in msgs]

    @app.get("/api/v1/assistant/suggestions")
    def assistant_suggestions(status: str | None = Query(default=None, max_length=16),
                              p: Principal = Depends(require("assistant:use"))) -> list[dict[str, Any]]:
        from ..assistant import public_suggestion
        return [public_suggestion(s) for s in ctx.store.list_suggestions(p.tenant_id, p.username, status)]

    @app.post("/api/v1/assistant/suggestions/{sid}/apply")
    def assistant_apply(sid: str, body: ApplyBody, p: Principal = Depends(require("assistant:use"))) -> dict:
        try:
            return ctx.assistant.apply(p, sid[:40], acknowledged=body.acknowledged, note=body.note)
        except Exception as exc:  # noqa: BLE001
            raise _err(exc) from exc

    @app.post("/api/v1/assistant/suggestions/{sid}/dismiss")
    def assistant_dismiss(sid: str, p: Principal = Depends(require("assistant:use"))) -> dict[str, Any]:
        try:
            return ctx.assistant.dismiss(p, sid[:40])
        except Exception as exc:  # noqa: BLE001
            raise _err(exc) from exc

    @app.get("/api/v1/assistant/actions")
    def assistant_actions(p: Principal = Depends(require("assistant:use"))) -> list[dict[str, Any]]:
        return [changes.describe(a) for a, s in changes.ACTIONS.items() if s.assistant_allowed]

    # -------------------------------------------------------------- changes
    @app.get("/api/v1/changes")
    def change_list(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                    action: str | None = Query(default=None, max_length=64),
                    q: str | None = Query(default=None, max_length=100),
                    p: Principal = Depends(require("changes:read"))) -> list[dict[str, Any]]:
        rows = ctx.store.list_changes(p.tenant_id, limit=limit, offset=offset, action=action, target=q)
        return [changes.view(ctx, r, masked=p.masked) for r in rows]

    @app.get("/api/v1/changes/{change_id}")
    def change_get(change_id: str, p: Principal = Depends(require("changes:read"))) -> dict[str, Any]:
        row = ctx.store.get_change(p.tenant_id, change_id[:40])
        if row is None:
            raise HTTPException(404, "change not found")
        out = changes.view(ctx, row, masked=p.masked, full=True)
        out["conflicts"] = changes.conflicts(ctx, row, masked=p.masked) if row["status"] == "applied" else []
        return out

    @app.get("/api/v1/changes/{change_id}/export")
    def change_export(change_id: str, p: Principal = Depends(require("changes:read"))) -> JSONResponse:
        """Forensic export: the signed record with both snapshots, the tenant public key and the audit entries."""
        row = ctx.store.get_change(p.tenant_id, change_id[:40])
        if row is None:
            raise HTTPException(404, "change not found")
        audit = [a for a in ctx.store.audit_rows(p.tenant_id, None, None, 100000)
                 if a["target"] == row["id"] or (a.get("details") or {}).get("rollback_change") == row["id"]]
        doc = {"format": "ala-change-record/1", "exported_at": to_iso(utcnow()), "exported_by": p.username,
               "record": changes.view(ctx, row, masked=p.masked, full=True),
               "verification": {"signature_valid": changes.verify_change(ctx, row),
                                "public_key_pem": ctx.keys.public_key_pem(p.tenant_id),
                                "audit_chain": ctx.audit.verify(p.tenant_id)},
               "audit_entries": audit}
        ctx.audit.record(p.tenant_id, p.username, "change.exported", row["id"], {})
        return JSONResponse(doc, headers={"Content-Disposition": f"attachment; filename={row['id']}.json"})

    @app.post("/api/v1/changes/{change_id}/rollback")
    def change_rollback(change_id: str, body: RollbackBody, p: Principal = Depends(require("changes:read"))) -> dict:
        try:
            row = changes.rollback(ctx, p, change_id[:40], reason=body.reason, acknowledged=body.acknowledged)
        except Exception as exc:  # noqa: BLE001
            raise _err(exc) from exc
        return changes.view(ctx, row, masked=p.masked, full=True)

    # --------------------------------------------------------- integrations
    @app.get("/api/v1/integrations/catalog")
    def integration_catalog(p: Principal = Depends(require("connectors:read"))) -> dict[str, Any]:
        from ..integrations import IntegrationManager
        return {"kinds": IntegrationManager.catalog(), "allow_private_targets": ctx.integrations.allow_private,
                "remote_llms_allowed": ctx.settings.llm.tenants_may_use_remote}

    @app.get("/api/v1/integrations")
    def integration_list(p: Principal = Depends(require("connectors:read"))) -> list[dict[str, Any]]:
        return ctx.integrations.list(p.tenant_id)

    @app.post("/api/v1/integrations", status_code=201)
    def integration_create(body: IntegrationBody, p: Principal = Depends(require("connectors:write"))) -> dict:
        row, result = perform(ctx, p, "integration.save", body.model_dump())
        return {**result, "change_id": row["id"]}

    @app.put("/api/v1/integrations/{row_id}")
    def integration_update(row_id: str, body: IntegrationBody,
                           p: Principal = Depends(require("connectors:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "integration.save", {**body.model_dump(), "row_id": row_id[:40]})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/integrations/{row_id}/enabled")
    def integration_enabled(row_id: str, body: EnabledBody, p: Principal = Depends(require("connectors:write"))) -> dict:
        row, result = perform(ctx, p, "integration.set_enabled", {"row_id": row_id[:40], "enabled": body.enabled})
        return {**result, "change_id": row["id"]}

    @app.delete("/api/v1/integrations/{row_id}")
    def integration_delete(row_id: str, p: Principal = Depends(require("connectors:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "integration.delete", {"row_id": row_id[:40]})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/integrations/{row_id}/test")
    async def integration_test(row_id: str, p: Principal = Depends(require("connectors:write"))) -> dict[str, Any]:
        from ..integrations import IntegrationError
        try:
            return await run_in_threadpool(ctx.integrations.test, p.tenant_id, row_id[:40])
        except IntegrationError as exc:
            raise HTTPException(404, str(exc)) from exc

    # ------------------------------------------------------- attack patterns
    @app.get("/api/v1/patterns")
    def pattern_list(p: Principal = Depends(require("rules:read"))) -> list[dict[str, Any]]:
        return ctx.store.list_custom_rules(p.tenant_id)

    @app.post("/api/v1/patterns/check")
    def pattern_check(body: PatternCheckBody, p: Principal = Depends(require("rules:read"))) -> dict[str, Any]:
        from ..detect.patterns import check
        return check(ctx, p.tenant_id, body.yaml)

    @app.post("/api/v1/patterns/dry-run")
    async def pattern_dry_run(body: PatternCheckBody, p: Principal = Depends(require("rules:write"))) -> dict:
        from ..detect.patterns import PatternError, dry_run
        try:
            return await run_in_threadpool(dry_run, ctx, p.tenant_id, body.yaml, limit=body.limit)
        except PatternError as exc:
            raise _err(exc) from exc

    @app.post("/api/v1/patterns/draft")
    async def pattern_draft(body: DraftBody, p: Principal = Depends(require("rules:write"))) -> dict[str, Any]:
        from ..detect.patterns import draft_with_llm
        from ..llm.providers import LLMError
        if not p.can("llm:use"):
            raise HTTPException(403, "permission 'llm:use' required")
        try:
            return await run_in_threadpool(draft_with_llm, ctx, p.tenant_id, p.username, body.description)
        except LLMError as exc:
            raise HTTPException(503, str(exc)) from exc

    @app.post("/api/v1/patterns", status_code=201)
    def pattern_create(body: PatternBody, p: Principal = Depends(require("rules:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "pattern.save", body.model_dump())
        return {**result, "change_id": row["id"]}

    @app.put("/api/v1/patterns/{row_id}")
    def pattern_update(row_id: str, body: PatternBody, p: Principal = Depends(require("rules:write"))) -> dict:
        row, result = perform(ctx, p, "pattern.save", {**body.model_dump(), "row_id": row_id[:40]})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/patterns/{row_id}/status")
    def pattern_status(row_id: str, body: PatternStatusBody, p: Principal = Depends(require("rules:write"))) -> dict:
        row, result = perform(ctx, p, "pattern.set_status", {"row_id": row_id[:40], "status": body.status})
        return {**result, "change_id": row["id"]}

    @app.delete("/api/v1/patterns/{row_id}")
    def pattern_delete(row_id: str, p: Principal = Depends(require("rules:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "pattern.delete", {"row_id": row_id[:40]})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/rules/{rule_id:path}/disable")
    def rule_disable(rule_id: str, p: Principal = Depends(require("rules:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "rule.disable", {"rule_id": rule_id[:200]})
        return {**result, "change_id": row["id"]}

    @app.post("/api/v1/rules/{rule_id:path}/enable")
    def rule_enable(rule_id: str, p: Principal = Depends(require("rules:write"))) -> dict[str, Any]:
        row, result = perform(ctx, p, "rule.enable", {"rule_id": rule_id[:200]})
        return {**result, "change_id": row["id"]}

    # ------------------------------------------------------------- ATT&CK
    def _attack_admin(p: Principal) -> None:
        if ctx.settings.mode == "multi" and "platform_admin" not in p.roles:
            raise HTTPException(403, "ATT&CK releases are shared by every organisation: a platform admin updates them")

    def _install_bundle(raw: bytes, p: Principal, source: str) -> dict[str, Any]:
        from ..mitre.attack import AttackDB
        from ..mitre.guidance import convert_guidance, load_guidance, write_guidance
        from ..mitre.importer import convert_bundle
        from ..util.jsonutil import safe_loads
        try:
            bundle = safe_loads(raw, max_bytes=512 * 1024 * 1024)
            data, advice = convert_bundle(bundle), convert_guidance(bundle)
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(400, f"not an ATT&CK STIX bundle: {exc}") from exc
        if not data["techniques"] or not data["tactics"]:
            raise HTTPException(400, "the bundle contains no techniques or tactics")
        dest_dir = ctx.data_dir / "attack"
        dest_dir.mkdir(parents=True, exist_ok=True)
        rel = "".join(ch for ch in data["release"] if ch.isalnum() or ch in ".-")[:20] or "unknown"
        dest = dest_dir / f"enterprise-attack-{rel}.json"
        previous = ctx.attack.release
        dest.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
        if advice["techniques"]:
            write_guidance({**advice, "release": rel}, dest_dir)
            load_guidance.cache_clear()
        from ..context import load_attack
        new = load_attack(ctx.data_dir)
        ctx.set_attack(new if new.release == data["release"] else AttackDB(data))
        ctx.audit.record("_platform", p.username, "attack.imported", data["release"],
                         {"source": source, "previous": previous, "techniques": len(data["techniques"])})
        ctx.audit.record(p.tenant_id, p.username, "attack.imported", data["release"], {"source": source})
        return {"release": data["release"], "previous": previous, "active": ctx.attack.release,
                "techniques": len(data["techniques"]), "tactics": len(data["tactics"]),
                "revoked": len(data["revoked"]), "deprecated": len(data["deprecated"]),
                "with_guidance": len(advice["techniques"]),
                "rule_errors": len(ctx.rule_errors)}

    @app.get("/api/v1/attack/releases")
    def attack_releases(p: Principal = Depends(require("attack:read"))) -> dict[str, Any]:
        from ..mitre.attack import DATA_DIR
        files = sorted({f.stem.removeprefix("enterprise-attack-") for d in (DATA_DIR, ctx.data_dir / "attack")
                        for f in d.glob("enterprise-attack-*.json")})
        return {"active": ctx.attack.release, "installed": files, "mitre_url": MITRE_ENTERPRISE_URL,
                "can_update": ctx.settings.mode == "single" or "platform_admin" in p.roles}

    @app.post("/api/v1/attack/import")
    async def attack_import(file: UploadFile = File(...), p: Principal = Depends(require("attack:update"))) -> dict:
        _attack_admin(p)
        raw = await file.read(512 * 1024 * 1024 + 1)
        if len(raw) > 512 * 1024 * 1024:
            raise HTTPException(413, "bundle too large")
        return await run_in_threadpool(_install_bundle, raw, p, f"upload:{(file.filename or '')[:100]}")

    @app.post("/api/v1/attack/update-from-mitre")
    async def attack_update(p: Principal = Depends(require("attack:update"))) -> dict[str, Any]:
        """Download the current Enterprise ATT&CK bundle from MITRE's GitHub (fixed URL, public addresses only)."""
        _attack_admin(p)
        import httpx

        from ..security.netguard import pinned_transport

        def fetch() -> bytes:
            transport = ctx.transport or pinned_transport(allow_private=False)
            with httpx.Client(timeout=180.0, transport=transport, follow_redirects=False) as c:
                with c.stream("GET", MITRE_ENTERPRISE_URL) as r:
                    if r.status_code != 200:
                        raise HTTPException(502, f"MITRE download failed: HTTP {r.status_code}")
                    buf = io.BytesIO()
                    for chunk in r.iter_bytes():
                        buf.write(chunk)
                        if buf.tell() > 512 * 1024 * 1024:
                            raise HTTPException(502, "MITRE bundle larger than 512 MB; refusing")
                    return buf.getvalue()
        try:
            raw = await run_in_threadpool(fetch)
        except httpx.HTTPError as exc:
            raise HTTPException(502, f"cannot download from MITRE: {type(exc).__name__}") from exc
        return await run_in_threadpool(_install_bundle, raw, p, "mitre-github")

    # -------------------------------------------------------------- agents
    @app.post("/api/v1/agents/heartbeat")
    def agent_heartbeat(body: HeartbeatBody, p: Principal = Depends(require("ingest:write"))) -> dict[str, Any]:
        """Record that an agent is alive. It shows as source "agent:NAME", so a dead agent is reported by the
        same silent-source checks (orchestrator, compliance) as a dead log source."""
        sid = f"agent:{body.agent}"
        ctx.store.bump_source_health(p.tenant_id, sid, "agent", events_n=0, failures_n=0, last_event_at=None)
        ctx.store.update_source_health(p.tenant_id, sid, expected_interval_s=body.interval_s, silent_alerted=False)
        doc = body.model_dump()
        doc["received_at"] = to_iso(utcnow())
        doc["sent_by"] = p.username                         # which token the agent used, for forensics
        ctx.store.kv_set(p.tenant_id, sid, doc)
        return {"ok": True, "server_time": doc["received_at"]}

    @app.get("/api/v1/agents")
    def agents(p: Principal = Depends(require("health:read"))) -> list[dict[str, Any]]:
        now = utcnow()
        out = []
        for r in ctx.store.list_source_health(p.tenant_id):
            if r["source_type"] != "agent":
                continue
            detail = ctx.store.kv_get(p.tenant_id, r["source_id"]) or {}
            out.append({**detail, "agent": r["source_id"][6:], "last_seen": r["last_received_at"],
                        "interval_s": r["expected_interval_s"], "state": agent_state(r, now)})
        return sorted(out, key=lambda a: a["agent"])

    # -------------------------------------------------------- orchestrator
    def status_doc(p: Principal) -> dict[str, Any]:
        rules, corrs = ctx.active_rules(p.tenant_id)
        src = ctx.store.list_source_health(p.tenant_id)
        snap = {"ala_events_total": sum(r["events_total"] or 0 for r in src),   # from the database: a restart keeps them
                "ala_parse_failures_total": sum(r["parse_failures"] or 0 for r in src), "sources": len(src)}
        if ctx.settings.mode == "single":
            snap = {**ctx.engine.metrics.snapshot(), **snap}
        elif "platform_admin" in p.roles:
            snap = {**snap, **ctx.engine.metrics.snapshot()}      # process-wide numbers: never shown across tenants
        every = [*rules, *corrs]                                  # what the page "All rules" lists, minus those switched off
        integ = ctx.integrations.list(p.tenant_id)
        llm_row = ctx.integrations.active_llm(p.tenant_id)
        open_incs = ctx.store.list_incidents(p.tenant_id, status="open", limit=500)
        by_sev: dict[str, int] = {}
        for i in open_incs:
            by_sev[i.severity] = by_sev.get(i.severity, 0) + 1
        return {
            "time": to_iso(utcnow()),
            "pipeline": {"mode": "scale-out (bus)" if ctx.distributed else "single node", "metrics": snap},
            "detection": {"rules": sum(1 for r in every if r.tenants is None),
                          "patterns": sum(1 for r in every if r.tenants is not None),
                          "correlations": len(corrs), "rule_errors": len(ctx.rule_errors),
                          "attack_release": ctx.attack.release,
                          "models": [x["id"] for x in ctx.registry.list() if x["status"] == "active"
                                     and x["tenant_id"] in (None, p.tenant_id)]},
            "incidents": {"open": len(open_incs), "by_severity": by_sev},
            "llm": ({"source": "integration", "name": llm_row["name"], "kind": llm_row["kind"],
                     "model": llm_row["config"].get("model"),
                     "last_test_ok": (llm_row.get("last_test") or {}).get("ok")} if llm_row else
                    {"source": "platform", "enabled": ctx.settings.llm.enabled, "provider": ctx.settings.llm.provider,
                     "model": ctx.settings.llm.model}),
            "integrations": {"total": len(integ), "enabled": sum(1 for r in integ if r["enabled"]),
                             "failing": [r["name"] for r in integ if r["enabled"]
                                         and (r.get("last_test") or {}).get("ok") is False],
                             "outputs": ctx.integrations.stats(p.tenant_id)},
            "audit": {"chain_entries": ctx.store.audit_count(p.tenant_id)},
            "agents": agent_counts(p),
        }

    def agent_counts(p: Principal) -> dict[str, int]:
        now = utcnow()
        counts = {"total": 0, "ok": 0, "late": 0, "silent": 0, "unknown": 0}
        for r in ctx.store.list_source_health(p.tenant_id):
            if r["source_type"] == "agent":
                counts["total"] += 1
                counts[agent_state(r, now)] += 1
        return counts

    @app.get("/api/v1/orchestrator/status")
    def orchestrator_status(p: Principal = Depends(require("health:read"))) -> dict[str, Any]:
        return status_doc(p)

    @app.get("/api/v1/stream")
    async def stream(request: Request, p: Principal = Depends(require("alerts:read"))) -> StreamingResponse:
        """Server-sent events: new or updated detections and incidents, and a status summary every 15 s.
        ``news`` is false when somebody only assigned an alert or gave a verdict: the page updates it and stays quiet.
        Reads the store, so it also sees work done by other ALA processes."""
        from ..api.app import _view

        async def gen():  # noqa: ANN202
            opened = since = to_iso(utcnow())
            recent = await run_in_threadpool(ctx.store.changed_since, p.tenant_id, days_ago(7), 500)
            seen = {r["id"]: (r["last_seen"] or "", r["score"] or 0)
                    for rows in recent.values() for r in rows if (r["updated_at"] or "") <= opened}

            def news(r: dict[str, Any]) -> bool:
                now, before = (r["last_seen"] or "", r["score"] or 0), seen.get(r["id"])
                seen[r["id"]] = now
                if before is None:                            # a new alert, or paperwork on a very old one
                    return max(r["created_at"] or "", now[0]) > opened
                return now[0] > before[0] or now[1] > before[1]

            last_status = 0.0
            started = time.monotonic()
            yield "retry: 5000\n\n"
            while time.monotonic() - started < STREAM_SECONDS:    # the reconnect re-checks the session
                if await request.is_disconnected():
                    break
                if time.monotonic() - last_status > STREAM_STATUS_SECONDS and \
                        not await run_in_threadpool(still_valid, ctx, p):
                    break                                     # signed out, disabled, idle, or roles changed
                now = to_iso(utcnow())
                changed = await run_in_threadpool(ctx.store.changed_since, p.tenant_id, since)
                since = max([since] + [r["updated_at"] for r in changed["detections"] + changed["incidents"]
                                       if r.get("updated_at")])
                for d in reversed(changed["detections"]):
                    v = _view(ctx, p, {**d, "news": news(d)})
                    yield f"event: detection\ndata: {dumps(v)}\n\n"
                for i in reversed(changed["incidents"]):
                    yield f"event: incident\ndata: {dumps(_view(ctx, p, {**i, 'news': news(i)}))}\n\n"
                if time.monotonic() - last_status > STREAM_STATUS_SECONDS:
                    last_status = time.monotonic()
                    doc = await run_in_threadpool(status_doc, p)
                    yield f"event: status\ndata: {dumps(doc)}\n\n"
                else:
                    yield f": keepalive {now}\n\n"
                await asyncio.sleep(STREAM_POLL_SECONDS)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    _ = Body
