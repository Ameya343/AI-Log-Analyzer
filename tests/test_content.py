"""What the console shows about detection: ATT&CK coverage, technique pages, the rule list; the credit that community authors
are owed; lowered levels; and bringing in a newer rule release or ATT&CK guidance."""
from __future__ import annotations

import gzip
import io
import json
import zipfile

import pytest
from conftest import build_ctx
from consolekit import small, world  # noqa: F401

from ala.detect.sigma import pack as packs
from ala.detect.sigma.tuning import ROUTINE
from ala.mitre.attack import default_db
from ala.mitre.guidance import convert_guidance, load_guidance, write_guidance

STATES = {"fired", "covered", "outside", "guidance", "open"}


def ok(r, code=200):
    assert r.status_code == code, r.text[:500]
    return r.json()


# ---------------------------------------------------------------------------- coverage
def test_no_technique_is_without_a_rule_or_an_explanation(world):  # noqa: F811
    cov = ok(world["adm"].get("/api/v1/attack/coverage"))
    db = default_db()
    rows = {t["id"]: t for t in cov["techniques"]}
    assert set(rows) == set(db.techniques) and cov["total_techniques"] == len(rows) > 650
    by = {s: [t for t in rows.values() if t["status"] == s] for s in STATES}
    assert sum(map(len, by.values())) == len(rows)
    assert not by["open"], [t["id"] for t in by["open"]]                       # nothing left unexplained
    assert len(by["fired"]) >= 10 and len(by["covered"]) + len(by["fired"]) >= 600
    for t in by["fired"] + by["covered"]:
        assert t["sources"]
    for t in by["outside"]:
        assert db.techniques[t["id"]]["platforms"] == ["PRE"] and not t["sources"]
    assert sum(t["status"] == "fired" for t in rows.values()) == cov["fired_techniques"]
    assert {t for r in rows.values() for t in r["tactics"]} <= {t["id"] for t in cov["tactics"]}


def test_a_switched_off_rule_no_longer_counts(small):  # noqa: F811
    adm = small["adm"]
    cov = {t["id"]: t for t in ok(adm.get("/api/v1/attack/coverage"))["techniques"]}
    tid = next(t for t, r in cov.items() if r["rules"] == 1 and r["sources"] == ["sigma"])
    page = ok(adm.get(f"/api/v1/attack/techniques/{tid}"))
    rid = next(r["id"] for r in page["rules"] if r["generates_alerts"])
    ok(adm.post(f"/api/v1/rules/{rid}/disable"))
    after = {t["id"]: t for t in ok(adm.get("/api/v1/attack/coverage"))["techniques"]}
    assert after[tid]["status"] in ("guidance", "outside") and after[tid]["rules"] == 0
    assert ok(adm.get(f"/api/v1/attack/techniques/{tid}"))["rules"][0]["disabled"] is True


def test_every_technique_has_a_page(world):  # noqa: F811
    adm = world["adm"]
    ids = list(default_db().techniques)
    for tid in ids[::7] + ["T1059", "T1059.001", "T1078.004"]:
        p = ok(adm.get(f"/api/v1/attack/techniques/{tid}"))
        assert p["id"] == tid and p["name"] and p["tactics"] and p["url"].startswith("https://attack.mitre.org/techniques/T")
        assert all(tid in r["techniques"] for r in p["rules"]) and p["rules_total"] >= len(p["rules"])
        assert p["guidance"]["notice"] and (p["outside"] or p["rules"] or p["guidance"]["strategies"]), tid
        for s in p["guidance"]["strategies"]:
            assert s["id"].startswith("DET") and s["analytics"]
    assert len(ok(adm.get("/api/v1/attack/techniques/T1059"))["subtechniques"]) >= 9
    for bad in ("T9999", "x", "T1059.999", "%2e%2e", "T1059'"):
        assert adm.get(f"/api/v1/attack/techniques/{bad}").status_code == 404


def test_older_technique_numbers_lead_to_the_new_one(world):  # noqa: F811
    db = default_db()
    old = next((o for o in ("T1562.001", "T1562", "T1070.001", "T1562.008") if db.resolve(o) and db.resolve(o) != o), None)
    if old is None:
        pytest.skip("this release renumbered none of them")
    p = ok(world["adm"].get(f"/api/v1/attack/techniques/{old.lower()}"))
    assert p["id"] == db.resolve(old) and p["requested"] == old


def test_the_navigator_layer_can_be_loaded(world):  # noqa: F811
    layer = ok(world["adm"].get("/api/v1/attack/navigator"))
    assert layer["domain"] == "enterprise-attack" and len(layer["techniques"]) > 600
    assert all(0 <= t["score"] <= 100 and t["techniqueID"].startswith("T") for t in layer["techniques"])


# ------------------------------------------------------------------------------- rules
def test_searching_the_rules(world):  # noqa: F811
    adm = world["adm"]
    first = ok(adm.get("/api/v1/rules/search"))
    assert first["total"] == first["all"] > 3500 and len(first["rows"]) == 100
    assert first["origins"]["community"] > 3200 and first["origins"]["builtin"] > 300
    total, seen = 0, set()
    for origin in ("builtin", "community", "yours"):
        total += ok(adm.get("/api/v1/rules/search", params={"origin": origin}))["total"]
    assert total == first["all"]
    for level in ("critical", "high", "medium", "low", "informational"):
        r = ok(adm.get("/api/v1/rules/search", params={"level": level, "limit": 500}))
        assert all(x["level"] == level for x in r["rows"])
    for offset in range(0, 1500, 500):
        seen |= {r["id"] for r in ok(adm.get("/api/v1/rules/search", params={"limit": 500, "offset": offset}))["rows"]}
    assert len(seen) == 1500                                                          # pages do not overlap
    both = ok(adm.get("/api/v1/rules/search", params={"q": "MIMIKATZ t1003", "limit": 500}))["rows"]
    assert both and all("mimikatz" in json.dumps(r).lower() and "T1003" in json.dumps(r["techniques"]) for r in both)
    assert ok(adm.get("/api/v1/rules/search", params={"q": "<script>alert(1)"}))["total"] == 0
    assert adm.get("/api/v1/rules/search", params={"origin": "evil"}).status_code == 422
    assert adm.get("/api/v1/rules/search", params={"limit": 5000}).status_code == 422


def test_a_community_rule_shows_its_author_licence_and_source(world):  # noqa: F811
    adm = world["adm"]
    rows = ok(adm.get("/api/v1/rules/search", params={"origin": "community", "limit": 500}))["rows"]
    for r in rows[::25]:
        d = ok(adm.get(f"/api/v1/rules/{r['id']}/details"))
        assert d["credit"]["license"] == packs.LICENSE and d["credit"]["url"].startswith("https://github.com/SigmaHQ/sigma/blob/r")
        assert d["credit"]["author"] and "detection:" in d["yaml"] or "correlation:" in d["yaml"]
    own = ok(adm.get("/api/v1/rules/search", params={"origin": "builtin", "limit": 20}))["rows"]
    assert all("credit" not in ok(adm.get(f"/api/v1/rules/{r['id']}/details")) for r in own)
    assert adm.get("/api/v1/rules/nothing/details").status_code == 404


def test_the_credit_goes_with_every_alert(tmp_path):
    """The Detection Rule License asks for the author in every message a match produces: alert, mail and SIEM document."""
    from cloud_samples import SAMPLES

    from ala.output.alerts import detection_alert
    from ala.parsers.base import RawRecord
    ctx = build_ctx(tmp_path)
    try:
        for name in ("github", "waf block", "aks audit"):
            st, payload, *_ = SAMPLES[name]
            ctx.engine.process([RawRecord("default", "s", st, payload)])
        ctx.engine.flush()
        dets = ctx.store.list_detections("default", limit=50)
        named = [(d, r["credit"]) for d in dets for r in (d.explanation or {}).get("rule_reasons", []) if r.get("credit")]
        assert named, "no community rule matched the samples"
        for d, credit in named:
            doc = detection_alert(d, ctx.attack)
            assert doc["rule"]["author"] and doc["rule"]["license"] == packs.LICENSE and doc["rule"]["reference"].startswith("https://github.com/SigmaHQ/")
            assert credit["author"] in json.dumps(doc, ensure_ascii=False)
        incs = [i for i in ctx.store.list_incidents("default", status=None, limit=50) if any(d.id in i.detection_ids for d, _ in named)]
        for i in incs:
            text, html = ctx.notifier.render_incident(i)
            who = next(c["author"] for d, c in named if d.id in i.detection_ids)
            assert who.split(",")[0] in text and who.split(",")[0] in html
    finally:
        ctx.close()


def test_cloud_alerts_say_which_cloud_account_and_region(world):  # noqa: F811
    from ala.output.alerts import detection_alert
    ctx = world["ctx"]
    docs = [detection_alert(d, ctx.attack) for d in ctx.store.list_detections("default", limit=1000)]
    cloudy = [d["cloud"] for d in docs if d.get("cloud")]
    assert {"aws", "azure"} <= {c["provider"] for c in cloudy} and any(c.get("account", {}).get("id") for c in cloudy)
    assert all(c.get("provider") for c in cloudy)


# ------------------------------------------------------------------------------- tuning
def test_lowered_rules_exist_say_so_and_do_not_alert_alone():
    rules = {r.id: r for r in packs.load_packs(["sigmahq"], default_db())[0]}
    raw = {str(d.get("id")): d for d in packs.read_pack(packs.pack_files()[0])["rules"]}
    missing = [i for i in ROUTINE if i not in rules]
    assert not missing, f"not in this release: {missing}"
    for i, why in ROUTINE.items():
        assert rules[i].level in ("low", "informational")
        if raw[i]["level"] not in ("low", "informational"):
            assert why in rules[i].ala["note"] and raw[i]["level"] in rules[i].ala["note"]
        assert raw[i]["level"] != "critical", "a rule its author calls critical is not routine"


# ------------------------------------------------------------------- a newer rule release
RULE = """title: Test rule {n}
id: 00000000-0000-4000-8000-{n:012d}
status: test
level: high
description: d
author: Eva Example
date: 2026-12-01
logsource: {{category: process_creation, product: windows}}
detection:
  sel: {{CommandLine|contains: 'evil{n}'}}
  condition: sel
tags: [attack.execution, attack.t1059]
"""


def archive(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in files.items():
            z.writestr(name, text)
    return buf.getvalue()


def test_a_release_archive_is_read_and_replaces_the_older_one(tmp_path):
    data = archive({"version.txt": "Sigma Rule Packages\nr2099-01-01", "rules/windows/a.yml": RULE.format(n=1), "rules/windows/b.yaml": RULE.format(n=2),
                    "rules/broken.yml": "title: [unclosed", "rules/wrong.yml": "title: x\nid: y\ndetection: {condition: sel}\nlogsource: {}\n",
                    "README.md": "no rule", "rules/other.yml": "just: data"})
    pack = packs.convert_zip(data)
    assert pack["release"] == "r2099-01-01" and [r["title"] for r in pack["rules"]] == ["Test rule 1", "Test rule 2"]
    assert len(pack["skipped"]) == 2
    packs.write_pack(pack, tmp_path)
    chosen, = packs.pack_files(tmp_path)
    assert chosen.parent == tmp_path                                                       # newer than the bundled one
    rules, corrs, errors = packs.load_packs(["sigmahq"], default_db(), (), tmp_path)
    assert len(rules) == 2 and not corrs and not errors and rules[0].author == "Eva Example"
    old = packs.convert_zip(archive({"r/a.yml": RULE.format(n=3)}), "2001-01-01")
    packs.write_pack(old, tmp_path / "old")
    assert packs.pack_files(tmp_path / "old")[0].parent == packs.PACK_DIR                    # an older one does not


@pytest.mark.parametrize("make,why", [
    (lambda: b"no archive", None), (lambda: archive({"a.txt": "x"}), "no Sigma rules"), (lambda: archive({}), "no Sigma rules"),
    (lambda: archive({f"r/{i}.yml": b"a: " + b"x" * (900 * 1024) for i in range(80)}), "too large"),
    (lambda: archive({f"r/{i}.txt": "" for i in range(packs.MAX_FILES + 1)}), "too large")])
def test_other_archives_are_refused(make, why):
    with pytest.raises((ValueError, zipfile.BadZipFile), match=why):
        packs.convert_zip(make())


def test_an_archive_that_lies_about_its_sizes_is_refused():
    """The directory of a zip file is written by its sender. Whatever it says, no more than that is read."""
    import struct
    data = bytearray(archive({"r/a.yml": b"a: " + b"x" * (3 * packs.MAX_FILE)}))
    at = data.rindex(b"PK\x01\x02")
    data[at + 24:at + 28] = struct.pack("<I", 100)                    # "100 bytes when unpacked"
    with pytest.raises((ValueError, zipfile.BadZipFile)):
        packs.convert_zip(bytes(data))


def test_rule_text_cannot_run_anything_or_leave_its_folder(tmp_path):
    evil = "!!python/object/apply:os.system ['echo x']"
    pack = packs.convert_zip(archive({"../../x.yml": RULE.format(n=1), "rules/e.yml": evil, "b.yml": "a: &a [x]\nb: [*a, *a]\n",
                                      "version.txt": "r2099-01-01"}))
    assert len(pack["rules"]) == 1 and any("e.yml" in s for s in pack["skipped"])
    dest = packs.write_pack({**pack, "release": "../../../x"}, tmp_path / "in")
    assert dest.parent == tmp_path / "in" and "/" not in dest.name


def test_importing_from_the_command_line(tmp_path, capsys, monkeypatch):
    from conftest import TEST_KEY

    from ala.cli import main
    monkeypatch.setenv("ALA_MASTER_KEY", TEST_KEY)
    (tmp_path / "all.zip").write_bytes(archive({"version.txt": "r2099-01-01", "rules/a.yml": RULE.format(n=1)}))
    (tmp_path / "bad.zip").write_bytes(b"nothing")
    base = ["--data-dir", str(tmp_path / "data")]
    assert main([*base, "rules", "import-sigma", str(tmp_path / "all.zip")]) == 0
    out = capsys.readouterr().out
    assert "r2099-01-01" in out and "1 rules" in out
    assert (tmp_path / "data" / "sigma" / "sigmahq-r2099-01-01.json.gz").is_file()
    assert main([*base, "rules", "import-sigma", str(tmp_path / "bad.zip")]) == 2
    assert main([*base, "rules", "import-sigma"]) == 2


# ------------------------------------------------------------------------ ATT&CK guidance
def test_guidance_covers_the_release_and_can_be_imported(tmp_path):
    db = default_db()
    g = load_guidance(db.release)
    assert g["release"] == db.release and "MITRE" in g["notice"]
    with_text = {t for t, rows in g["techniques"].items() if any(a["text"] for s in rows for a in s["analytics"])}
    assert len(with_text) > 600 and with_text <= set(db.techniques) | {db.resolve(t) for t in with_text}
    bundle = {"objects": [
        {"type": "x-mitre-collection", "id": "c", "x_mitre_version": "99.0"},
        {"type": "attack-pattern", "id": "ap", "name": "T", "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}]},
        {"type": "x-mitre-detection-strategy", "id": "s", "name": "S", "x_mitre_analytic_refs": ["a", "gone"],
         "external_references": [{"source_name": "mitre-attack", "external_id": "DET0001"}]},
        {"type": "x-mitre-analytic", "id": "a", "description": "watch", "x_mitre_platforms": ["Linux"], "x_mitre_log_source_references": [
            {"name": "auditd", "channel": "EXECVE", "x_mitre_data_component_ref": "d"}],
         "external_references": [{"source_name": "mitre-attack", "external_id": "AN0001"}]},
        {"type": "x-mitre-data-component", "id": "d", "name": "Process Creation"},
        {"type": "relationship", "id": "r", "relationship_type": "detects", "source_ref": "s", "target_ref": "ap"},
        {"type": "relationship", "id": "r2", "relationship_type": "detects", "source_ref": "nobody", "target_ref": "ap"}]}
    data = convert_guidance(bundle)
    assert data["release"] == "99.0" and data["techniques"]["T1059"][0]["analytics"][0]["logs"] == [["Process Creation", "auditd", "EXECVE"]]
    path = write_guidance(data, tmp_path)
    assert json.loads(gzip.decompress(path.read_bytes())) == data
    assert load_guidance("99.0", str(tmp_path)) == data and load_guidance("98.0", str(tmp_path))["release"] == g["release"]


# ------------------------------------------------------------ the simulated attack across clouds
def test_the_multi_cloud_attack_becomes_one_incident(world):  # noqa: F811
    """One person, three vendors, one story: created and hidden in several clouds, joined into one incident."""
    ctx = world["ctx"]
    incs = ctx.store.list_incidents("default", status=None, limit=500)
    multi = [i for i in incs if len((i.entities or {}).get("cloud_identity", [])) >= 3]
    assert multi, "no incident joins the clouds"
    dets = ctx.store.get_detections("default", multi[0].detection_ids)
    clouds = {e["cloud"] for d in dets for e in d.evidence or [] if e.get("cloud")}
    assert len(clouds) >= 3, clouds
    assert len({r for d in dets for r in d.rule_ids}) >= 4 and multi[0].severity in ("high", "critical")
