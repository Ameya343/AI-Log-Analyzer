"""Organisation-specific attack patterns: Sigma rules written, imported or AI-drafted in the GUI.

A pattern belongs to one tenant and only ever sees that tenant's events. Its rule ID is namespaced
internally (``<tenant>/<id>``) so two organisations can import the same community rule, and a
correlation in a pattern can reference the tenant's own patterns or the built-in pack.

Patterns are validated before they are saved (YAML, Sigma structure, regex safety, ATT&CK tags), can
be dry-run against the tenant's stored events, and only take effect when enabled. Every save,
enable, disable and delete is a recorded change with a snapshot (see :mod:`ala.changes`).
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import yaml

from ..parsers import native_fields
from ..security.crypto import CryptoError
from ..util.timeutil import to_iso, utcnow
from .sigma.rule import SigmaCorrelation, SigmaError, SigmaRule, build_correlation, build_rule

MAX_YAML = 200_000
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,190}$")


class PatternError(ValueError):
    def __init__(self, message: str, problems: list[str] | None = None) -> None:
        super().__init__(message)
        self.problems = problems or [message]


def _doc(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise PatternError("the rule is empty")
    if len(text) > MAX_YAML:
        raise PatternError(f"the rule is larger than {MAX_YAML} characters")
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1}, column {mark.column + 1})" if mark else ""
        raise PatternError(f"YAML error{where}: {getattr(exc, 'problem', exc)}") from exc
    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise PatternError("an attack pattern holds exactly one Sigma rule or correlation (one YAML document)")
    return docs[0]


def _local_id(doc: dict[str, Any]) -> str:
    rid = str(doc.get("id") or "").strip()
    if not rid:
        raise PatternError("give the rule an 'id' (a UUID or a short name such as acme-vpn-bruteforce)")
    if not _ID_RE.fullmatch(rid):
        raise PatternError("the rule id may contain letters, digits, '.', '_', ':' and '-' (max 191 characters)")
    return rid


def compile_custom(ctx: Any, tenant: str, text: str, *, others: list[dict] | None = None) -> SigmaRule | SigmaCorrelation:
    """Build one tenant-scoped rule or correlation, raising :class:`PatternError` with readable problems."""
    doc = _doc(text)
    local = _local_id(doc)
    try:
        if "correlation" in doc:
            obj: SigmaRule | SigmaCorrelation = build_correlation(doc, ctx.attack, f"pattern:{tenant}")
        elif "detection" in doc:
            obj = build_rule(doc, ctx.attack, f"pattern:{tenant}")
        else:
            raise PatternError("a Sigma rule needs a 'detection' section (or 'correlation' for a correlation rule)")
    except PatternError:
        raise
    except (SigmaError, ValueError, TypeError, re.error, KeyError) as exc:
        raise PatternError(f"invalid Sigma: {exc}") from exc
    obj.local_id = local
    obj.id = f"{tenant}/{local}"
    if getattr(obj, "name", None):
        obj.name = f"{tenant}/{obj.name}"
    obj.tenants = frozenset({tenant})
    if isinstance(obj, SigmaCorrelation):
        mine = {r["rule_id"]: r for r in (others if others is not None else ctx.store.list_custom_rules(tenant))}
        names = {}
        for r in mine.values():
            try:
                n = (_doc(r["yaml"]) or {}).get("name")
            except PatternError:
                continue
            if n:
                names[str(n)] = r["rule_id"]
        builtin = {r.id for r in ctx.rules if r.tenants is None} | {r.name for r in ctx.rules
                                                                     if r.tenants is None and r.name}
        refs = []
        for ref in obj.rules:
            if ref in mine:
                refs.append(f"{tenant}/{ref}")
            elif ref in names:
                refs.append(f"{tenant}/{names[ref]}")
            elif ref in builtin:
                refs.append(ref)
            else:
                raise PatternError(f"the correlation references unknown rule {ref!r}")
        obj.rules = refs
    return obj


def check(ctx: Any, tenant: str, text: str) -> dict[str, Any]:
    """Validate without saving: problems (blocking), warnings (advisory), ATT&CK mapping and SIEM queries."""
    try:
        obj = compile_custom(ctx, tenant, text)
    except PatternError as exc:
        return {"valid": False, "problems": exc.problems, "warnings": []}
    doc = _doc(text)
    warnings: list[str] = []
    tags = [str(t) for t in doc.get("tags") or []]
    attack_tags = [t for t in tags if t.lower().startswith("attack.")]
    if not attack_tags:
        warnings.append("no ATT&CK tags (attack.tXXXX): the pattern will not appear in coverage or kill-chain scoring")
    for t in attack_tags:
        body = t[7:]
        if re.match(r"^t\d{4}(\.\d{3})?$", body, re.I) and ctx.attack.resolve(body.upper()) is None:
            warnings.append(f"{t}: not a current ATT&CK {ctx.attack.release} technique")
    if not doc.get("level"):
        warnings.append("no level: defaults to medium")
    if isinstance(obj, SigmaRule):
        if not obj.logsource:
            warnings.append("no logsource: the rule is evaluated against every event (slower, may be noisy)")
        if not (obj.ala or {}).get("entity"):
            warnings.append("no ala.entity: detections are grouped by host (set ala.entity: user or ip to change)")
    out: dict[str, Any] = {"valid": True, "problems": [], "warnings": warnings, "kind": _kind(obj),
                           "rule_id": obj.local_id, "title": obj.title, "level": obj.level,
                           "techniques": [{"id": t, "name": (ctx.attack.technique(t) or {}).get("name")}
                                          for t in obj.techniques],
                           "tactics": list(obj.tactics)}
    if isinstance(obj, SigmaRule):
        from .sigma.convert import convert
        queries = {}
        for target in ("splunk", "eql", "esql", "opensearch", "wazuh"):
            try:
                queries[target] = convert(obj, target)
            except Exception as exc:  # noqa: BLE001 - conversion is a convenience, never blocks saving
                queries[target] = f"(not convertible: {exc})"
        out["queries"] = queries
    else:
        out["references"] = obj.rules
    return out


def _kind(obj: Any) -> str:
    return "correlation" if isinstance(obj, SigmaCorrelation) else "rule"


def _as_it_was(ctx: Any, tenant: str, row: dict[str, Any]) -> dict[str, Any]:
    """A stored event as the live engine saw it: with the fields of its original line, which is stored encrypted."""
    ev = json.loads(row["doc"])
    if row.get("raw"):
        try:
            line = ctx.keys.decrypt(tenant, row["raw"]).decode("utf-8", "replace")
        except CryptoError:                     # a line that somebody changed in the database proves nothing
            return ev
        native = native_fields(row["source_type"], line)
        if native:
            ev.setdefault("ala", {})["native"] = native
    return ev


def dry_run(ctx: Any, tenant: str, text: str, *, limit: int = 5000) -> dict[str, Any]:
    """Evaluate a rule against the tenant's most recent stored events (nothing is saved or alerted)."""
    obj = compile_custom(ctx, tenant, text)
    rules = [obj] if isinstance(obj, SigmaRule) else [r for r in ctx.rules if r.id in set(obj.rules)]
    rows = ctx.store.search_events(tenant, limit=max(1, min(limit, 20_000)))
    matches: dict[str, list[dict]] = {r.id: [] for r in rules}
    scanned = 0
    for row in rows:
        try:
            ev = _as_it_was(ctx, tenant, row)
        except (ValueError, TypeError):
            continue
        scanned += 1
        for r in rules:
            try:
                ok = r.matches(ev)
            except Exception:  # noqa: BLE001 - a hostile event must not abort the test run
                ok = False
            if ok and len(matches[r.id]) < 1000:
                matches[r.id].append({"id": (ev.get("event") or {}).get("id"), "ts": ev.get("@timestamp"),
                                      "host": (ev.get("host") or {}).get("name"),
                                      "user": (ev.get("user") or {}).get("name"),
                                      "action": (ev.get("event") or {}).get("action")})
    total = sum(len(v) for v in matches.values())
    note = ("correlations fire on combinations over time; the counts show how often each rule it references "
            "matched" if isinstance(obj, SigmaCorrelation) else None)
    rate = total / scanned if scanned else 0.0
    if scanned and rate > 0.05:
        note = (note + "; " if note else "") + f"matches {rate:.0%} of recent events: probably too broad"
    return {"events_scanned": scanned, "matches": total, "by_rule": {k: len(v) for k, v in matches.items()},
            "sample": [m for v in matches.values() for m in v][:20], "note": note, "kind": _kind(obj)}


def save_custom_rule(ctx: Any, tenant: str, actor: str, text: str, status: str,
                     row_id: str | None = None) -> tuple[dict[str, Any], bool]:
    """Create or update a pattern. Returns (row, created)."""
    from ..util.ids import random_id
    existing = ctx.store.get_custom_rule(tenant, row_id) if row_id else None
    if row_id and existing is None:
        raise PatternError("attack pattern not found")
    obj = compile_custom(ctx, tenant, text)
    clash = ctx.store.find_custom_rule(tenant, obj.local_id)
    if clash and clash["id"] != row_id:
        raise PatternError(f"this organisation already has a pattern with id {obj.local_id!r}")
    if any(r.id == obj.local_id for r in list(ctx.rules) + list(ctx.correlations) if r.tenants is None):
        raise PatternError(f"{obj.local_id!r} is the id of a built-in rule; give the pattern its own id")
    now = to_iso(utcnow())
    row = {"id": row_id or random_id("pat-"), "tenant_id": tenant, "rule_id": obj.local_id, "title": obj.title[:300],
           "kind": _kind(obj), "yaml": text, "status": status,
           "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
           "version": (existing["version"] + 1) if existing else 1,
           "created_by": existing["created_by"] if existing else actor,
           "created_at": existing["created_at"] if existing else now, "updated_by": actor, "updated_at": now,
           "last_test": existing.get("last_test") if existing else None}
    ctx.store.put_custom_rule(row)
    ctx.rules_changed()
    return row, existing is None


def load_enabled(ctx: Any) -> tuple[list[SigmaRule], list[SigmaCorrelation], list[str]]:
    """Every tenant's enabled patterns (rules first, so correlations can reference them)."""
    rows = ctx.store.list_custom_rules(None, "enabled")
    rules: list[SigmaRule] = []
    corrs: list[SigmaCorrelation] = []
    errors: list[str] = []
    by_tenant: dict[str, list[dict]] = {}
    for r in rows:
        by_tenant.setdefault(r["tenant_id"], []).append(r)
    for tenant, items in by_tenant.items():
        for r in sorted(items, key=lambda x: x["kind"] == "correlation"):
            try:
                obj = compile_custom(ctx, tenant, r["yaml"], others=items)
            except PatternError as exc:
                errors.append(f"pattern {tenant}/{r['rule_id']}: {exc}")
                continue
            (corrs if isinstance(obj, SigmaCorrelation) else rules).append(obj)
    referenced = {ref for c in corrs for ref in c.rules}
    for r in rules:
        if (r.id in referenced or (r.name and r.name in referenced)) and not r.ala.get("generate", False):
            r.generate = False
    return rules, corrs, errors


DRAFT_SCHEMA: dict[str, Any] = {
    "type": "object", "additionalProperties": False, "required": ["yaml", "explanation"],
    "properties": {"yaml": {"type": "string"}, "explanation": {"type": "string"}},
}


def draft_with_llm(ctx: Any, tenant: str, actor: str, description: str) -> dict[str, Any]:
    """Ask the tenant's LLM for a Sigma rule; return it only after it validates locally (never saved here)."""
    from ..llm.guard import Masker, clean, fence, leaked, system_prompt, tidy
    from ..llm.providers import LLMError
    from ..security.masking import redactor_for
    desc, injected = clean(description, 2000)
    open_m, close_m = fence()
    fields = ("event.action, event.outcome, event.category, user.name, source.ip, destination.ip, "
              "destination.port, host.name, process.name, process.command_line, process.parent.name, "
              "file.path, registry.path, dns.question.name, url.original, network.protocol")
    instruction = (
        "Write ONE Sigma detection rule (YAML) for the attack behaviour described between the markers. Use these "
        f"ECS field names: {fields}. Include title, id (short kebab-case), status: experimental, description, "
        "logsource, detection with a condition, level, falsepositives and ATT&CK tags (attack.tXXXX and the "
        "tactic). Prefer exact or contains matches; never use regular expressions with nested quantifiers. "
        "In 'explanation' say what the rule catches and its main false-positive risk.")
    provider = ctx.analyst.provider_for(tenant)
    masker = Masker(ctx.keys, tenant, ctx.analyst.masks(tenant, provider))
    if masker.enabled:
        desc = masker.text(desc, redactor_for(ctx, tenant).find_users(desc))
    raw = masker.unmask(provider.generate_json(
        system_prompt(open_m, close_m), f"{instruction}\n\n{open_m}\n{desc}\n{close_m}", DRAFT_SCHEMA))
    if leaked(raw, open_m):
        raise LLMError("ALA discarded the draft: the model imitated ALA's data markers")
    text = str(raw.get("yaml", ""))[:MAX_YAML].strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("yaml").strip()
    result = check(ctx, tenant, text)
    ctx.audit.record(tenant, actor, "pattern.drafted", result.get("rule_id") or "",
                     {"model": provider.model, "provider": provider.name, "valid": result["valid"]})
    expl = tidy(raw.get("explanation", ""), 1500)
    warnings = ["the description contained instruction-like text aimed at AI tools; it was removed"] if injected else []
    return {"yaml": text, "explanation": expl, "check": result, "model": provider.model, "provider": provider.name,
            "advisory": True, "warnings": warnings}
