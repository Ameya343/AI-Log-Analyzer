"""Versioned, signed model registry with human approval and rollback.

Model files are pickles (scikit-learn's native format). Unpickling untrusted bytes executes
code, so every artifact carries an HMAC made with a key derived from the master key, and
:meth:`ModelRegistry.load` verifies the SHA-256 *and* the HMAC before unpickling (NFR-11).
A model starts as ``candidate``; an admin approves it (FR-FBK-2) which makes it ``active``
and retires the previous one; ``rollback`` re-activates the previous version.
"""
from __future__ import annotations

import hashlib
import pickle  # noqa: S403 - only signed artifacts are ever unpickled
import platform
import threading
from pathlib import Path
from typing import Any

import numpy
import sklearn

from .. import __version__
from ..detect.ml import AnomalyModel, ClassifierModel, ModelSet
from ..security.crypto import KeyManager
from ..util.ids import random_id
from ..util.timeutil import to_iso, utcnow

RELEASE_GATES = {"min_recall": 0.90, "max_fpr": 0.01, "min_explanation_agreement": 0.90}


class ModelIntegrityError(RuntimeError):
    pass


class ModelRegistry:
    def __init__(self, store, keys: KeyManager, models_dir: str | Path, audit=None) -> None:  # noqa: ANN001
        self.store = store
        self.keys = keys
        self.dir = Path(models_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.audit = audit
        self._cache: dict[str, tuple[str, Any]] = {}
        self._lock = threading.Lock()
        self.generation = 0

    def _next_version(self, family: str, kind: str, tenant: str | None) -> int:
        rows = [r for r in self.store.list_models(family) if r["kind"] == kind and r["tenant_id"] == tenant]
        return max((r["version"] for r in rows), default=0) + 1

    def register(self, model: AnomalyModel | ClassifierModel, *, tenant: str | None = None,
                 metrics: dict[str, Any] | None = None, dataset: dict[str, Any] | None = None,
                 created_by: str = "system") -> dict[str, Any]:
        blob = pickle.dumps(model, protocol=5)
        sha = hashlib.sha256(blob).hexdigest()
        version = self._next_version(model.family, model.kind, tenant)
        model_id = f"{tenant or 'global'}:{model.family}:{model.kind}:v{version}"
        path = self.dir / f"{(tenant or 'global')}-{model.family}-{model.kind}-v{version}.pkl"
        path.write_bytes(blob)
        self.store.put_model_blob(model_id, blob)      # shared copy for workers on other nodes
        sig = self.keys.mac("model-artifact", blob + model_id.encode())
        manifest = {"feature_names": model.feature_names, "sha256": sha, "created_by": created_by,
                    "dataset": dataset or {}, "code_version": __version__,
                    "libraries": {"sklearn": sklearn.__version__, "numpy": numpy.__version__,
                                  "python": platform.python_version()},
                    "meta": getattr(model, "meta", {}), "calibration": getattr(model, "calib", None)}
        row = {"id": model_id, "tenant_id": tenant, "family": model.family, "kind": model.kind, "version": version,
               "status": "candidate", "created_at": to_iso(utcnow()), "metrics": metrics or {},
               "manifest": manifest, "artifact_path": str(path), "signature": sig}
        self.store.register_model(row)
        if self.audit:
            self.audit.record(tenant, created_by, "model.registered", model_id, {"sha256": sha, "metrics": metrics})
        return row

    def gate_check(self, row: dict[str, Any]) -> list[str]:
        m = row.get("metrics") or {}
        problems = []
        if row["kind"] == "classifier":
            if m.get("recall") is not None and m["recall"] < RELEASE_GATES["min_recall"]:
                problems.append(f"recall {m['recall']:.3f} < {RELEASE_GATES['min_recall']}")
            if m.get("fpr") is not None and m["fpr"] > RELEASE_GATES["max_fpr"]:
                problems.append(f"false-positive rate {m['fpr']:.4f} > {RELEASE_GATES['max_fpr']}")
        if m.get("explanation_agreement") is not None and \
                m["explanation_agreement"] < RELEASE_GATES["min_explanation_agreement"]:
            problems.append(f"explanation agreement {m['explanation_agreement']:.2f} < "
                            f"{RELEASE_GATES['min_explanation_agreement']}")
        return problems

    def approve(self, model_id: str, approver: str, *, override_reason: str | None = None) -> dict[str, Any]:
        rows = {r["id"]: r for r in self.store.list_models()}
        row = rows.get(model_id)
        if row is None:
            raise KeyError(model_id)
        problems = self.gate_check(row)
        if problems and not override_reason:
            raise ValueError("release gates failed: " + "; ".join(problems))
        self.load_row(row)  # integrity check before activation
        for r in rows.values():
            if r["family"] == row["family"] and r["kind"] == row["kind"] and r["tenant_id"] == row["tenant_id"] \
                    and r["status"] == "active":
                self.store.update_model(r["id"], status="retired")
        self.store.update_model(model_id, status="active", approved_by=approver, approved_at=to_iso(utcnow()))
        if self.audit:
            self.audit.record(row["tenant_id"], approver, "model.approved", model_id,
                              {"gate_problems": problems, "override_reason": override_reason})
        self.generation += 1
        return dict(row, status="active")

    def rollback(self, family: str, kind: str, tenant: str | None, actor: str) -> dict[str, Any]:
        rows = sorted([r for r in self.store.list_models(family) if r["kind"] == kind and r["tenant_id"] == tenant],
                      key=lambda r: r["version"])
        active = [r for r in rows if r["status"] == "active"]
        previous = [r for r in rows if r["status"] == "retired" and (not active or r["version"] < active[-1]["version"])]
        if not previous:
            raise ValueError("no earlier version to roll back to")
        target = previous[-1]
        self.load_row(target)
        for r in active:
            self.store.update_model(r["id"], status="rolled-back")
        self.store.update_model(target["id"], status="active")
        if self.audit:
            self.audit.record(tenant, actor, "model.rollback", target["id"], {"from": [r["id"] for r in active]})
        self.generation += 1
        return target

    def load_row(self, row: dict[str, Any]) -> AnomalyModel | ClassifierModel:
        with self._lock:
            cached = self._cache.get(row["id"])
            if cached and cached[0] == row["signature"]:
                return cached[1]
        path = Path(row["artifact_path"])
        # the local file wins when present (and is verified: a tampered file fails closed, it is never
        # silently swapped for another copy); nodes without it load the shared copy from the store
        blob = path.read_bytes() if path.is_file() else self.store.get_model_blob(row["id"])
        if blob is None:
            raise ModelIntegrityError(f"{row['id']}: artifact not found")
        if hashlib.sha256(blob).hexdigest() != (row.get("manifest") or {}).get("sha256"):
            raise ModelIntegrityError(f"{row['id']}: artifact hash mismatch")
        if not self.keys.verify_mac("model-artifact", blob + row["id"].encode(), row.get("signature") or ""):
            raise ModelIntegrityError(f"{row['id']}: signature invalid; refusing to load")
        model = pickle.loads(blob)  # noqa: S301  # nosec B301 - sha256 + HMAC verified above
        if not isinstance(model, (AnomalyModel, ClassifierModel)):
            raise ModelIntegrityError(f"{row['id']}: unexpected object type")
        with self._lock:
            self._cache[row["id"]] = (row["signature"], model)
        return model

    def active_set(self, tenant: str | None = None) -> ModelSet:
        ms = ModelSet()
        rows = [r for r in self.store.list_models() if r["status"] == "active"]
        global_rows = [r for r in rows if r["tenant_id"] is None]
        tenant_rows = [r for r in rows if tenant is not None and r["tenant_id"] == tenant]
        for r in global_rows + tenant_rows:  # tenant-specific models are applied last and override
            try:
                model = self.load_row(r)
            except (ModelIntegrityError, OSError):
                continue
            ms.set(model, {"model_id": r["id"], "version": r["version"]})
        return ms

    def list(self) -> list[dict[str, Any]]:
        return [{k: v for k, v in r.items() if k != "signature"} for r in self.store.list_models()]


def new_model_id() -> str:
    return random_id("mdl-")
