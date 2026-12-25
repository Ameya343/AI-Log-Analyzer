"""Dashboards and alerts that ALA creates in a SIEM: look at a plan, carry it out, take it away, download it."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

from ..changes import SiemChoice
from ..siem import ADAPTERS, SiemError, choice_of, public
from ..siem.content import CONS, EFFECT, PROS
from .auth import Principal, require


class _Body(BaseModel):
    model_config = {"extra": "forbid"}


class PlanBody(_Body):
    choice: SiemChoice
    prune: bool = False


class DeployBody(PlanBody):
    plan_sha: str = Field(pattern=r"^[0-9a-f]{64}$")
    restart: bool = False
    acknowledged: bool = False


class RemoveBody(_Body):
    restart: bool = False
    acknowledged: bool = False


class PackageBody(_Body):
    kind: Literal["siem.splunk", "siem.elastic", "siem.opensearch", "siem.wazuh"]
    integration_id: str | None = Field(default=None, max_length=40)
    choice: SiemChoice


def install(app: FastAPI, ctx: Any) -> None:
    from ..integrations import KINDS
    from .console import _err, perform

    def need_tick(ticked: bool) -> None:
        if not ticked:
            raise HTTPException(400, "tick the confirmation box first")

    @app.get("/api/v1/siem")
    def siem_overview(p: Principal = Depends(require("connectors:read"))) -> dict[str, Any]:
        rows = ctx.store.list_integrations(p.tenant_id, "siem.")
        return {**ctx.siem.options(), "kinds": [{"kind": k, "label": KINDS[k].label} for k in ADAPTERS],
                "connections": [{"id": r["id"], "name": r["name"], "kind": r["kind"], "label": KINDS[r["kind"]].label,
                                 "enabled": r["enabled"], "objects": len(ctx.siem.known(p.tenant_id, r["id"])),
                                 "rules_by_manager": bool(r["config"].get("manager_url"))} for r in rows if r["kind"] in ADAPTERS]}

    @app.post("/api/v1/siem/package")
    def siem_package(body: PackageBody, p: Principal = Depends(require("siem:deploy"))) -> Response:
        try:
            name, data = ctx.siem.package(p.tenant_id, body.kind, body.integration_id, choice_of(body.choice))
        except SiemError as exc:
            raise _err(exc) from exc
        ctx.audit.record(p.tenant_id, p.username, "siem.package_downloaded", name, {"kind": body.kind})
        return Response(data, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/api/v1/siem/{row_id}/plan")
    def siem_plan(row_id: str, body: PlanBody, p: Principal = Depends(require("siem:deploy"))) -> dict[str, Any]:
        """Compares with what is in the SIEM now. Writes nothing."""
        try:
            return public(ctx.siem.plan(p.tenant_id, row_id[:40], choice_of(body.choice), prune=body.prune))
        except Exception as exc:  # noqa: BLE001 - mapped to HTTP errors, anything else re-raised
            raise _err(exc) from exc

    @app.post("/api/v1/siem/{row_id}/deploy")
    def siem_deploy(row_id: str, body: DeployBody, p: Principal = Depends(require("siem:deploy"))) -> dict[str, Any]:
        need_tick(body.acknowledged)
        row, result = perform(ctx, p, "siem.deploy", {"integration_id": row_id[:40], **body.model_dump()},
                              reason={"effect": EFFECT, "pros": list(PROS), "cons": list(CONS)})
        return {**result, "change_id": row["id"], "summary": row["summary"]}

    @app.get("/api/v1/siem/{row_id}/objects")
    def siem_objects(row_id: str, p: Principal = Depends(require("siem:deploy"))) -> dict[str, Any]:
        """What removing would delete."""
        try:
            keys, notes = ctx.siem.removable(p.tenant_id, row_id[:40])
        except Exception as exc:  # noqa: BLE001
            raise _err(exc) from exc
        return {"objects": keys, "notes": notes, "restart": any(k.startswith(("rule-file/", "decoder-file/")) for k in keys)}

    @app.post("/api/v1/siem/{row_id}/remove")
    def siem_remove(row_id: str, body: RemoveBody, p: Principal = Depends(require("siem:deploy"))) -> dict[str, Any]:
        need_tick(body.acknowledged)
        row, result = perform(ctx, p, "siem.remove", {"integration_id": row_id[:40], **body.model_dump()})
        return {**result, "change_id": row["id"], "summary": row["summary"]}
