"""ATT&CK lookups, tag normalisation and kill-chain ordering.

ATT&CK v19 retired *Defense Evasion*: TA0005 is now **Stealth** and the new **Defense
Impairment** tactic is TA0112; several techniques were revoked (for example T1070.001 ->
T1685.005). Community Sigma rules still carry the old tags, so :meth:`AttackDB.normalize_tags`
translates them to the loaded release automatically.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "attack"
_TECH_RE = re.compile(r"^t\d{4}(\.\d{3})?$", re.I)
_LEGACY_TACTICS = {"defense-evasion", "defense_evasion", "defenseevasion"}


def _norm(s: str) -> str:
    return re.sub(r"[\s_]+", "-", s.strip().lower())


class AttackDB:
    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data
        self.release: str = data["release"]
        self.tactics: list[dict[str, Any]] = sorted(data["tactics"], key=lambda t: t["order"])
        self._by_short = {t["shortname"]: t for t in self.tactics}
        self._by_id = {t["id"]: t for t in self.tactics}
        self._by_name = {_norm(t["name"]): t for t in self.tactics}
        self.techniques: dict[str, dict[str, Any]] = data["techniques"]
        self.revoked: dict[str, str] = data.get("revoked", {})
        self.deprecated: set[str] = set(data.get("deprecated", []))

    # -------------------------------------------------------------- loading
    @classmethod
    def load(cls, release: str | None = None, path: str | Path | None = None) -> "AttackDB":
        if path is None:
            path = _default_file(release)
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    # ----------------------------------------------------------- techniques
    def resolve(self, tid: str) -> str | None:
        """Current ID for a technique, following revocations; ``None`` if unknown or deprecated."""
        if not isinstance(tid, str):
            return None
        t = tid.strip().upper()
        seen = set()
        while t in self.revoked and t not in seen:
            seen.add(t)
            t = self.revoked[t]
        if t in self.techniques:
            return t
        return None

    def technique(self, tid: str) -> dict[str, Any] | None:
        r = self.resolve(tid)
        return self.techniques.get(r) if r else None

    def technique_name(self, tid: str) -> str:
        r = self.resolve(tid)
        if not r:
            return tid
        info = self.techniques[r]
        if info["sub"]:
            parent = self.techniques.get(r.split(".")[0])
            if parent:
                return f"{parent['name']}: {info['name']}"
        return info["name"]

    def tactics_for(self, tid: str) -> list[str]:
        info = self.technique(tid)
        return list(info["tactics"]) if info else []

    # -------------------------------------------------------------- tactics
    def tactic(self, ref: str) -> dict[str, Any] | None:
        if not ref or not isinstance(ref, str):
            return None
        ref_n = _norm(ref)
        return (self._by_short.get(ref_n) or self._by_id.get(ref.strip().upper())
                or self._by_name.get(ref_n))

    def tactic_name(self, ref: str) -> str:
        t = self.tactic(ref)
        return t["name"] if t else ref

    def tactic_id(self, ref: str) -> str | None:
        t = self.tactic(ref)
        return t["id"] if t else None

    def stage_index(self, ref: str) -> int:
        t = self.tactic(ref)
        return t["order"] if t else -1

    # ------------------------------------------------------- normalisation
    def normalize(self, techniques: Iterable[str] = (), tactics: Iterable[str] = ()) -> tuple[list[str], list[str]]:
        """Resolve technique IDs to this release and derive the tactic list (deduplicated, kill-chain ordered)."""
        techs: list[str] = []
        for t in techniques:
            r = self.resolve(t)
            if r and r not in techs:
                techs.append(r)
        tacs: list[str] = []
        legacy = False
        for t in tactics:
            if not isinstance(t, str):
                continue
            if _norm(t) in _LEGACY_TACTICS:
                legacy = True
                continue
            info = self.tactic(t)
            if info and info["shortname"] not in tacs:
                tacs.append(info["shortname"])
        derived = [s for tid in techs for s in self.techniques[tid]["tactics"]]
        if legacy:
            moved = [s for s in derived if s in ("stealth", "defense-impairment")]
            for s in moved or ["stealth"]:
                if s not in tacs:
                    tacs.append(s)
        if not tacs:
            for s in derived:
                if s not in tacs:
                    tacs.append(s)
        tacs.sort(key=self.stage_index)
        return techs, tacs

    def normalize_tags(self, tags: Iterable[str]) -> tuple[list[str], list[str]]:
        """Sigma tags (``attack.t1110.003``, ``attack.credential_access``) to (techniques, tactics)."""
        techs, tacs = [], []
        for tag in tags or ():
            tag = str(tag).strip()
            if not tag.lower().startswith("attack."):
                continue
            body = tag[7:]
            if _TECH_RE.match(body):
                techs.append(body.upper())
            elif re.match(r"^[gs]\d{4}$", body, re.I):
                continue  # groups and software are not techniques
            else:
                tacs.append(body)
        return self.normalize(techs, tacs)


@lru_cache(maxsize=4)
def _default_file(release: str | None) -> Path:
    files = sorted(DATA_DIR.glob("enterprise-attack-*.json"),
                   key=lambda p: [int(x) for x in re.findall(r"\d+", p.stem)])
    if not files:
        raise FileNotFoundError(f"no ATT&CK data in {DATA_DIR}; run 'ala mitre import <bundle>'")
    if release:
        for f in files:
            if f.stem.endswith(release):
                return f
        raise FileNotFoundError(f"ATT&CK release {release} not installed")
    return files[-1]


@lru_cache(maxsize=1)
def default_db() -> AttackDB:
    return AttackDB.load()
