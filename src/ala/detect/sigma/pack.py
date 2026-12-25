"""Community rule packs: the SigmaHQ collection, stored as one compressed file that loads fast.

The rules stay the work of their authors. They are published under the Detection Rule License (DRL) 1.1, which asks
that the author stays named wherever a rule is shared and in every message that a match produces, so ``author``,
``license`` and a link to the original go with each rule into the console, the alerts and the exports.

    ala rules import-sigma sigma_all_rules.zip      # a newer SigmaHQ release: a data change, not a code change
"""
from __future__ import annotations

import gzip
import io
import json
import re
import zipfile
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import yaml

from ...mitre.attack import AttackDB
from .rule import SigmaCorrelation, SigmaError, SigmaRule, build_correlation, build_rule
from .tuning import ROUTINE

PACK_DIR = Path(__file__).resolve().parents[2] / "data" / "sigma"
LICENSE = "Detection Rule License 1.1"
LICENSE_URL = "https://github.com/SigmaHQ/Detection-Rule-License"
KEEP = ("id", "title", "status", "level", "description", "author", "date", "modified", "logsource", "detection", "tags",
        "falsepositives", "references", "correlation", "name")
MAX_FILES, MAX_FILE, MAX_TOTAL = 20_000, 1024 * 1024, 64 * 1024 * 1024
# Rules that cannot fire as published, and the correction: (text in the rule, replacement, what was wrong).
CORRECTIONS = {
    "53d4bb30-3f36-4e8a-b078-69d36c4a79ff": (
        '"CommandLine": "RunWizard"', '"CommandLine|contains": "RunWizard"',
        "ALA corrected this rule: as published it asks for a command line that equals RunWizard and also has a GUID"),
}
# Text that the authors left for the user to fill in. Such a rule would match nearly everything, or nothing.
_PLACEHOLDER = re.compile(r"^<\d+%?$|use OR for multiple|^Insert |^\{.*(your|here).*\}$", re.I)
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def convert_zip(data: bytes, release: str = "") -> dict[str, Any]:
    """Reads a SigmaHQ release archive. Only YAML rule text is read; nothing is unpacked to disk."""
    rules, skipped, total = [], [], 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_TOTAL:
            raise ValueError("the archive is too large for a rule collection")
        for i in infos:
            if i.filename.endswith("version.txt") and not release and i.file_size < 1000:
                m = re.search(r"r?\d{4}-\d{2}-\d{2}", z.read(i).decode("utf-8", "replace"))
                release = m.group(0) if m else ""
            if not i.filename.lower().endswith((".yml", ".yaml")) or i.file_size > MAX_FILE:
                continue
            with z.open(i) as fh:
                raw = fh.read(MAX_FILE + 1)        # the size in the directory is not trusted
            total += len(raw)
            if len(raw) > MAX_FILE or total > MAX_TOTAL:
                raise ValueError("the archive is too large for a rule collection")
            try:
                docs = [d for d in yaml.load_all(raw, _Loader) if isinstance(d, dict)]   # noqa: S506 - a safe loader
            except yaml.YAMLError as exc:
                skipped.append(f"{i.filename}: {str(exc)[:100]}")
                continue
            for d in docs:
                if "detection" not in d and "correlation" not in d:
                    continue
                doc = _corrected({k: _plain(d[k]) for k in KEEP if d.get(k) not in (None, "", [])})
                try:
                    (build_correlation if "correlation" in doc else build_rule)(doc)
                except (SigmaError, ValueError, TypeError, re.error) as exc:
                    skipped.append(f"{i.filename}: {str(exc)[:160]}")
                    continue
                doc["path"] = i.filename.replace("\\", "/").lstrip("/")
                rules.append(doc)
    if not rules:
        raise ValueError("no Sigma rules in this archive")
    release = release if not release or release.startswith("r") else "r" + release
    rules.sort(key=lambda d: (d["path"], str(d.get("id"))))
    return {"name": "sigmahq", "label": "SigmaHQ community rules", "release": release or "unknown", "license": LICENSE,
            "license_url": LICENSE_URL, "source": "https://github.com/SigmaHQ/sigma", "rules": rules, "skipped": skipped}


def _corrected(doc: dict[str, Any]) -> dict[str, Any]:
    fix = CORRECTIONS.get(str(doc.get("id")))
    text = json.dumps(doc)
    if fix is None or fix[0] not in text:
        return doc
    out: dict[str, Any] = json.loads(text.replace(fix[0], fix[1]))
    out["ala"] = {"note": fix[2]}
    return out


def _plain(v: Any) -> Any:
    """YAML dates and other objects as plain JSON values."""
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v if isinstance(v, (str, int, float, bool)) or v is None else str(v)


def write_pack(pack: dict[str, Any], folder: str | Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / f"{pack['name']}-{re.sub(r'[^A-Za-z0-9.-]', '', pack['release'])}.json.gz"
    body = json.dumps(pack, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with open(dest, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as fh:
        fh.write(body)
    return dest


def pack_files(extra_dir: str | Path | None = None) -> list[Path]:
    """The newest release of every pack. One that was imported into the data folder replaces the bundled one."""
    newest: dict[str, tuple[str, int, Path]] = {}
    for rank, folder in enumerate((PACK_DIR, Path(extra_dir) if extra_dir else None)):
        for f in sorted(folder.glob("*.json.gz")) if folder and folder.is_dir() else []:
            name, _, release = f.name[: -len(".json.gz")].partition("-")
            if name not in newest or (release, rank) >= newest[name][:2]:
                newest[name] = (release, rank, f)
    return [f for _, _, f in newest.values()]


@lru_cache(maxsize=4)
def _read(path: str, mtime: int) -> dict[str, Any]:
    with gzip.open(path, "rb") as fh:
        body = fh.read(MAX_TOTAL * 2 + 1)
    if len(body) > MAX_TOTAL * 2:
        raise ValueError("rule pack too large")
    return json.loads(body)


def read_pack(path: str | Path) -> dict[str, Any]:
    return _read(str(path), Path(path).stat().st_mtime_ns)


@lru_cache(maxsize=4)
def _compile(path: str, mtime: int, release: str, attack_id: int) -> tuple[tuple, tuple, tuple]:
    pack, attack = _read(path, mtime), _ATTACK[attack_id]
    rules: list[SigmaRule] = []
    corrs: list[SigmaCorrelation] = []
    errors: list[str] = []
    for doc in pack["rules"]:
        url = f"{pack['source']}/blob/{pack['release']}/{doc.get('path', '')}"
        try:
            obj = (build_correlation if "correlation" in doc else build_rule)(doc, attack, url)
        except (SigmaError, ValueError, TypeError, KeyError, re.error) as exc:
            errors.append(f"{pack['name']}: {doc.get('title', '?')}: {exc}")
            continue
        obj.pack = pack["name"]
        if obj.id in ROUTINE and obj.level not in ("low", "informational"):
            obj.ala = {**obj.ala, "note": f"Level lowered from {obj.level} to low, {ROUTINE[obj.id]}"}
            obj.level = "low"
        if isinstance(obj, SigmaRule) and placeholders(obj):
            obj.generate = False
            obj.ala = {**obj.ala, "generate": False, "note": "Off until you fill in: " + "; ".join(placeholders(obj))[:300]}
        (corrs if "correlation" in doc else rules).append(obj)
    return tuple(rules), tuple(corrs), tuple(errors)


def credit(rule: SigmaRule | SigmaCorrelation) -> dict[str, str] | None:
    """What the licence asks to show with every match of a community rule."""
    if not rule.pack:
        return None
    return {"author": (rule.author or "unknown author")[:300], "license": LICENSE, "source": "SigmaHQ", "url": rule.path}


def placeholders(rule: SigmaRule) -> list[str]:
    return [str(v) for s in rule.selections.values() for alt in s.alternatives for c in alt for v in c.expected
            if isinstance(v, str) and "re" not in c.modifiers and _PLACEHOLDER.search(v)]


_ATTACK: dict[int, AttackDB | None] = {}


def load_packs(names: Iterable[str], attack: AttackDB | None, disabled: Iterable[str] = (),
               extra_dir: str | Path | None = None) -> tuple[list[SigmaRule], list[SigmaCorrelation], list[str]]:
    """Compiled rules, shared by every context of the process (they are never changed after loading)."""
    names, off = set(names), set(disabled)
    rules: list[SigmaRule] = []
    corrs: list[SigmaCorrelation] = []
    errors: list[str] = []
    for f in pack_files(extra_dir):
        if f.name.split("-", 1)[0] not in names:
            continue
        key = id(attack)
        _ATTACK[key] = attack               # keeps the object alive, so its id stays unique
        try:
            r, c, e = _compile(str(f), f.stat().st_mtime_ns, getattr(attack, "release", ""), key)
        except (OSError, ValueError, KeyError, EOFError) as exc:
            errors.append(f"rule pack {f.name}: {exc}")
            continue
        rules += [x for x in r if x.id not in off]
        corrs += [x for x in c if x.id not in off]
        errors += e
    return rules, corrs, errors


def silence_referenced(rules: list[SigmaRule], corrs: list[SigmaCorrelation]) -> list[SigmaRule]:
    """Rules that a correlation counts do not alert on their own (copies, because pack rules are shared)."""
    wanted = {r for c in corrs for r in c.rules}
    return [replace(r, generate=False) if r.generate and (r.id in wanted or (r.name and r.name in wanted))
            and not r.ala.get("generate", False) else r for r in rules]
