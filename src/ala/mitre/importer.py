"""Convert MITRE's official ATT&CK STIX 2.1 bundle into ALA's compact data file.

Moving to a new ATT&CK release is a data change, not a code change (FR-MIT-2)::

    ala mitre import enterprise-attack.json

The bundle is published at github.com/mitre-attack/attack-stix-data.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..util.jsonutil import safe_loads
from .guidance import convert_guidance, write_guidance


def _ext_id(obj: dict[str, Any]) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def convert_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    objs = bundle.get("objects", [])
    collection = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    tactics_by_ref = {o["id"]: o for o in objs if o.get("type") == "x-mitre-tactic"}
    matrix = next((o for o in objs if o.get("type") == "x-mitre-matrix"), None)
    if matrix is None:
        raise ValueError("bundle has no x-mitre-matrix object; is this an ATT&CK bundle?")
    tactics = []
    for order, ref in enumerate(matrix.get("tactic_refs", [])):
        t = tactics_by_ref[ref]
        tactics.append({"id": _ext_id(t), "name": t["name"], "shortname": t["x_mitre_shortname"], "order": order})

    stix_to_tid: dict[str, str] = {}
    techniques: dict[str, dict[str, Any]] = {}
    deprecated: list[str] = []
    revoked_ids: set[str] = set()
    for o in objs:
        if o.get("type") != "attack-pattern":
            continue
        tid = _ext_id(o)
        if not tid:
            continue
        stix_to_tid[o["id"]] = tid
        if o.get("revoked"):
            revoked_ids.add(tid)
            continue
        if o.get("x_mitre_deprecated"):
            deprecated.append(tid)
            continue
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "sub": bool(o.get("x_mitre_is_subtechnique")),
        }
    revoked: dict[str, str] = {}
    for o in objs:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            src, dst = stix_to_tid.get(o["source_ref"]), stix_to_tid.get(o["target_ref"])
            if src and dst and src in revoked_ids:
                revoked[src] = dst
    return {
        "domain": "enterprise-attack",
        "release": str(collection.get("x_mitre_version", "unknown")),
        "source": "MITRE ATT&CK STIX 2.1 bundle (github.com/mitre-attack/attack-stix-data)",
        "tactics": tactics,
        "techniques": dict(sorted(techniques.items())),
        "revoked": dict(sorted(revoked.items())),
        "deprecated": sorted(deprecated),
    }


def import_bundle(src: str | Path, dest_dir: str | Path) -> Path:
    bundle = safe_loads(Path(src).read_bytes(), max_bytes=512 * 1024 * 1024)
    data = convert_bundle(bundle)
    write_guidance(convert_guidance(bundle), dest_dir)
    dest = Path(dest_dir) / f"enterprise-attack-{data['release']}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    return dest
