"""Pick the best local model this machine can run, or explain why a cloud API is the better choice."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from .hardware import Hardware

CATALOG = Path(__file__).resolve().parent / "catalog.yaml"
OS_RESERVE_GB = 3.0


@lru_cache(maxsize=1)
def load_catalog() -> dict[str, Any]:
    return yaml.safe_load(CATALOG.read_text(encoding="utf-8"))


@dataclass
class Recommendation:
    id: str
    name: str
    pull: str
    fit: str                 # gpu | hybrid | cpu | no
    memory_needed_gb: float
    est_tokens_per_s: float
    score: float
    prior: float
    measured: float | None
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def memory_needed(entry: dict[str, Any], num_ctx: int = 8192) -> float:
    """Weights + KV cache + runtime overhead (rule of thumb for 4-bit GGUF in Ollama/llama.cpp)."""
    kv = 0.06 * entry["params_b"] ** 0.75 * (num_ctx / 8192)
    return round(entry["size_gb"] + kv + 0.5, 2)


def _speed(entry: dict[str, Any], fit: str, hw: Hardware) -> float:
    active = max(entry.get("active_b", entry["params_b"]), 0.5)
    if fit == "gpu":
        return round(min(150.0, 280.0 / active), 1)
    if fit == "hybrid":
        return round(min(40.0, 70.0 / active), 1)
    if fit == "cpu":
        return round(min(25.0, max(1.0, hw.cores * 4.0 / active)), 1)
    return 0.0


def recommend(hw: Hardware, *, num_ctx: int = 8192, measured: dict[str, float] | None = None,
              installed: set[str] | None = None) -> list[Recommendation]:
    measured = measured or {}
    installed = installed or set()
    ram_budget = max(0.0, max(hw.ram_available_gb, hw.ram_total_gb * 0.75) - OS_RESERVE_GB)
    vram = hw.best_vram_gb
    out: list[Recommendation] = []
    for e in load_catalog()["local"]:
        need = memory_needed(e, num_ctx)
        if vram and need <= vram * 0.95:
            fit = "gpu"
        elif vram and need <= vram + ram_budget and not hw.unified_memory:
            fit = "hybrid"
        elif need <= ram_budget:
            fit = "cpu"
        else:
            fit = "no"
        speed = _speed(e, fit, hw)
        reasons = [f"needs about {need:.1f} GB; this machine has {vram:.1f} GB GPU memory and about "
                   f"{ram_budget:.1f} GB RAM to spare"]
        m = measured.get(e["id"]) or measured.get(e["pull"])
        quality = m * 100 if m is not None else float(e["prior"])
        if m is not None:
            reasons.append(f"measured {m * 100:.0f}% on ALA's log-analysis benchmark on this machine")
        score = quality
        if fit == "gpu":
            score += 10
            reasons.append("fits entirely in GPU memory (fast)")
        elif fit == "hybrid":
            reasons.append("splits between GPU and system RAM (usable, slower)")
        elif fit == "cpu":
            score -= 8
            reasons.append("runs on CPU only (slow for long incidents)")
        else:
            score = -1
            reasons.append("does not fit in memory")
        # An incident summary is roughly 600 output tokens; analysts wait for it, so speed matters.
        if 0 < speed < 5:
            score -= 15
            reasons.append(f"estimated {speed:.0f} tokens/s is too slow for interactive use")
        elif 0 < speed < 15:
            score -= 8
            reasons.append(f"estimated {speed:.0f} tokens/s: about {600 / speed:.0f} s per incident summary")
        elif 0 < speed < 30:
            score -= 3
        if e.get("security_specialized"):
            reasons.append("trained specifically for security work")
        if e["pull"] in installed or e["id"] in installed:
            score += 3
            reasons.append("already installed")
        out.append(Recommendation(e["id"], e["name"], e["pull"], fit, need, speed, round(score, 1),
                                  float(e["prior"]), m, reasons))
    out.sort(key=lambda r: r.score, reverse=True)
    return out


def advice(hw: Hardware, recs: list[Recommendation]) -> str:
    usable = [r for r in recs if r.fit != "no"]
    if not usable:
        return ("No catalogued local model fits this machine. Use a cloud API (set llm.provider to anthropic and "
                "llm.allow_remote: true) or run ALA's LLM on a larger server.")
    best = usable[0]
    text = f"Best local model for this machine: {best.name} ({best.fit}, about {best.est_tokens_per_s:.0f} tokens/s)."
    stronger = [r for r in usable if r.prior > best.prior + 5 and r.fit != "no"]
    if stronger:
        s = stronger[0]
        text += (f" For the best answers at lower speed use {s.name} ({s.fit}, about "
                 f"{s.est_tokens_per_s:.0f} tokens/s), e.g. for overnight report drafting.")
    if best.fit != "gpu" or best.prior < 75:
        text += (" A cloud API such as claude-opus-5-5 gives higher quality if your policy allows sending "
                 "pseudonymised incident data off the network.")
    return text
