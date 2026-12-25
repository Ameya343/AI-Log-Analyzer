"""Every rule, converted for Splunk, Elastic, OpenSearch and Wazuh, must find exactly what ALA's own engine finds.

For each rule a matching event is built, then changed in several ways (a field missing, another value, an exception
that applies). ALA's engine gives the right answer; the converted text is run by the stand-ins in ``siem_eval``.
"""
from __future__ import annotations

import json
import random
import re
from functools import lru_cache
from pathlib import Path

import pytest
from rule_events import event_for
from siem_eval import EQL, SPL, dsl, wazuh, wazuh_log, wazuh_windows

from ala.detect.sigma.convert import (EQLConverter, NotConvertible, OpenSearchConverter, SplunkConverter, WazuhConverter,
                                      convert)
from ala.detect.sigma.pack import load_packs
from ala.detect.sigma.rule import build_rule, load_rules
from ala.detect.sigma.sources import BOOLS, IPS, NUMERIC, PRODUCTS, product_of

RULES_DIR = Path(__file__).parents[1] / "src" / "ala" / "rules"


@lru_cache(1)
def rules() -> dict:
    from ala.mitre.attack import default_db
    own = load_rules([RULES_DIR], default_db())[0]
    return {r.id: r for r in load_packs(["sigmahq"], default_db())[0] + own if r.generate}


def rule(y: str):
    import yaml
    return build_rule(yaml.safe_load(y))


# ---------------------------------------------------------------------------------------------- the four stand-ins
def variants(r, seed: int = 0) -> list[dict]:
    """Records under Sigma's field names: the matching one first, then changed ones."""
    base = event_for(r, seed)
    if base is None:
        return []
    rng = random.Random(f"{r.id}|{seed}")
    native, raw = base["ala"]["native"], base["event"]["original"]
    out = [(dict(native), raw)]
    for f in list(native)[:4]:
        out.append(({k: v for k, v in native.items() if k != f}, raw))
        out.append(({**native, f: "zz-other"}, raw))
    for name in list(r.selections)[:5]:                        # make another selection true as well: often an exception
        alone = build_like(r, name)
        extra = event_for(alone, seed) if alone else None
        if extra:
            out.append(({**native, **extra["ala"]["native"]}, raw))
    rng.shuffle(out[1:])
    return out


def build_like(r, name: str):
    from dataclasses import replace
    return replace(r, conditions=[("sel", name)], id=f"{r.id}~{name}")


def truth(r, native: dict, raw: str) -> bool:
    ls = {k: str(v).lower() for k, v in r.logsource.items() if k in ("product", "service", "category")}
    return r.matches({"ala": {"tenant": "default", "native": native, **ls}, "event": {"original": raw}})


def typed(doc: dict) -> dict | None:
    """ECS stores some fields as numbers, addresses or yes/no; a record that could not be stored is left out."""
    for f, v in list(doc.items()):
        if f in NUMERIC:
            if not re.fullmatch(r"\d+(\.0)?", str(v)):
                return None
            doc[f] = int(float(v))
        elif f in BOOLS:
            if str(v).lower() not in ("true", "false"):
                return None
            doc[f] = str(v).lower() == "true"
        elif f in IPS:
            if v == "-":
                del doc[f]
            elif not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]*:[0-9a-fA-F:]*", str(v)):
                return None
        else:
            doc[f] = str(v)
    return doc


def renamed(src, r, native: dict) -> dict | None:
    """The record under that SIEM's field names; None where the comparison would say nothing about the rule."""
    doc: dict = {}
    used = {c.field for s in r.selections.values() for alt in s.alternatives for c in alt if c.field}
    for f in used - set(native):
        try:
            name = src.fields(f)
        except NotConvertible:
            return None
        if any(name == scope for alt in src.any_of for scope, _ in alt) or name in src.terms:
            return None                       # the rule asks for a field without which the SIEM has no such log at all
        if name in IPS and any(x == "-" for s in r.selections.values() for alt in s.alternatives for c in alt
                               if c.field == f for x in c.expected):
            return None                       # Windows writes "-", ECS leaves the field out: both mean "no address"
    for f, v in native.items():
        try:
            name = src.fields(f)
        except NotConvertible:
            return None
        if v == "" or isinstance(v, (list, dict)) or doc.get(name, v) != v:
            return None                                        # two Sigma fields share one name there
        doc[name] = v
    return doc


def ask(siem: str, r, native: dict, raw: str) -> bool | None:
    if siem == "splunk":
        c = SplunkConverter()
        src, q = c.source(r), c.convert(r)
        doc = renamed(src, r, native)
        if doc is None:
            return None
        for f, v in re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"|(?<!\w)$^', src.terms)[:3]:
            doc.setdefault(f, v.replace("*", ""))
        for f, v in re.findall(r"(\w+)=(\w+)", src.terms):
            doc.setdefault(f, v)
        return SPL(q).matches({k: str(v) for k, v in doc.items()}, raw)
    if siem == "wazuh":
        c = WazuhConverter()
        src, _ = c.entries(r)
        doc = renamed(src, r, native)
        if doc is None:
            return None
        for f, v in (src.any_of[0] if src.any_of else ()):
            doc.setdefault(f, v[0])
        plain = {k: str(v) for k, v in doc.items()}
        doc = {k: wazuh_windows(v) if k.startswith("win.") else v for k, v in plain.items()}
        xml = c.convert(r)
        got = {wazuh(xml, doc, wazuh_log(x, raw), set(src.parents)) is not None for x in (doc, plain)}
        assert len(got) == 1, "the answer depends on how often the log escapes a backslash"
        return got.pop()
    c = EQLConverter() if siem == "elastic" else OpenSearchConverter()
    src = c.source(r)
    doc = renamed(src, r, native)
    doc = typed(doc) if doc is not None else None
    if doc is None:
        return None
    for f, v in (src.any_of[0] if src.any_of else ()):
        doc.setdefault(f, v[0])
    if src.any_of and not any(all(doc.get(f) in v for f, v in alt) for alt in src.any_of):
        return None                                            # a record from another log than the rule is about
    return EQL(c.query(r)[0]).matches(doc) if siem == "elastic" else dsl(c.query(r)[0], doc)


@pytest.mark.parametrize("rid", sorted(rules()))
def test_converted_rule_finds_what_ala_finds(rid):
    r = rules()[rid]
    cases = variants(r)
    assert cases, "no matching event could be built"
    assert truth(r, *cases[0])
    for siem in ("splunk", "elastic", "opensearch", "wazuh"):
        try:
            convert(r, siem)
        except NotConvertible as exc:
            assert len(str(exc)) > 20                          # always a reason a person can use
            continue
        assert product_of(r) in PRODUCTS
        for native, raw in cases:
            got = ask(siem, r, native, raw)
            if got is not None:
                assert got == truth(r, native, raw), f"{siem}: {json.dumps(native)[:600]}\n{convert(r, siem)[:1500]}"
