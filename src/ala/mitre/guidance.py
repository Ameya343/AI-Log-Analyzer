"""MITRE's own detection guidance: one detection strategy per technique, with analytics per platform.

This is written advice (which logs to collect, what to look for), not something that runs. ALA shows it beside its
rules, so that for a technique without a rule the analyst still sees what to look for and which logs are missing.

ATT&CK content: (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation.
"""
from __future__ import annotations

import gzip
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

NOTICE = ("© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of "
          "The MITRE Corporation.")
DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "attack"
MAX_BYTES = 64 * 1024 * 1024


def _ext_id(obj: dict[str, Any]) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def convert_guidance(bundle: dict[str, Any]) -> dict[str, Any]:
    """The detection strategies and analytics of a STIX bundle, by technique ID."""
    objs = [o for o in bundle.get("objects", []) if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    by_id = {o["id"]: o for o in objs if "id" in o}
    release = next((str(o.get("x_mitre_version")) for o in objs if o.get("type") == "x-mitre-collection"), "unknown")
    out: dict[str, list[dict[str, Any]]] = {}
    for rel in objs:
        if rel.get("type") != "relationship" or rel.get("relationship_type") != "detects":
            continue
        strategy, technique = by_id.get(rel["source_ref"]), by_id.get(rel["target_ref"])
        if not strategy or not technique or strategy.get("type") != "x-mitre-detection-strategy":
            continue
        analytics = []
        for ref in strategy.get("x_mitre_analytic_refs", []):
            a = by_id.get(ref)
            if a is None:
                continue
            logs = []
            for s in a.get("x_mitre_log_source_references", []):
                component = by_id.get(s.get("x_mitre_data_component_ref", ""), {}).get("name", "")
                logs.append([component, s.get("name", ""), s.get("channel", "")])
            analytics.append({"id": _ext_id(a), "platforms": a.get("x_mitre_platforms", []),
                              "text": a.get("description", ""), "logs": logs,
                              "tune": [[m.get("field", ""), m.get("description", "")]
                                       for m in a.get("x_mitre_mutable_elements", [])]})
        tid = _ext_id(technique)
        if tid:
            out.setdefault(tid, []).append({"id": _ext_id(strategy), "name": strategy["name"], "analytics": analytics})
    return {"release": release, "notice": NOTICE, "techniques": dict(sorted(out.items()))}


def write_guidance(data: dict[str, Any], folder: str | Path) -> Path:
    dest = Path(folder) / f"detection-strategies-{data['release']}.json.gz"
    dest.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(dest, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as fh:
        fh.write(body)
    return dest


@lru_cache(maxsize=4)
def load_guidance(release: str, extra_dir: str | None = None) -> dict[str, Any]:
    """Guidance of this ATT&CK release; the packaged one if the release came without."""
    folders = [Path(extra_dir)] if extra_dir else []
    names = [f / f"detection-strategies-{release}.json.gz" for f in [*folders, DATA_DIR]]
    for path in [*names, *sorted(DATA_DIR.glob("detection-strategies-*.json.gz"), reverse=True)]:
        if path.is_file():
            with gzip.open(path, "rb") as fh:
                data: dict[str, Any] = json.loads(fh.read(MAX_BYTES))
            return data
    return {"release": "none", "notice": NOTICE, "techniques": {}}
