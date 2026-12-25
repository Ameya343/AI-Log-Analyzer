"""Framework packs are YAML data files; adding a framework (GDPR, NIST CSF, HIPAA...) is a data change."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DIR = Path(__file__).resolve().parent / "frameworks"

# Breach duties for frameworks whose deadline is set by the organisation's own plan.
DEFAULT_BREACH = {
    "pci_dss_4_0_1": [{"authority": "Acquirer and payment brands", "action": "Notify per incident response plan and "
                       "brand rules", "due_hours": 24, "basis": "Req. 12.10.1 (ALA target: 24 h)"}],
    "iso27001_2022": [{"authority": "Internal incident management / interested parties", "action": "Report per the "
                       "incident management procedure", "due_hours": 72, "basis": "A.5.24-5.26 (policy target)"}],
    "soc2_tsc": [{"authority": "Affected customers and management", "action": "Communicate per incident response "
                  "program", "due_hours": 72, "basis": "CC7.4 (policy target)"}],
}


@lru_cache(maxsize=1)
def load_all() -> dict[str, dict[str, Any]]:
    out = {}
    for f in sorted(DIR.glob("*.yaml")):
        data = yaml.safe_load(f.read_text(encoding="utf-8"))
        data.setdefault("breach", DEFAULT_BREACH.get(data["id"], []))
        out[data["id"]] = data
    return out


def get(framework_id: str) -> dict[str, Any]:
    fw = load_all().get(framework_id)
    if fw is None:
        raise KeyError(f"unknown framework {framework_id}")
    return fw


def minimum_retention_days(framework_ids: list[str]) -> int:
    return max([int(load_all()[f].get("retention_days", 0)) for f in framework_ids if f in load_all()] or [0])
