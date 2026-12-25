"""Generated: every technique, revoked ID, deprecated ID and tactic in the bundled ATT&CK v20.1 release.

Sigma rules from the community and from older ALA versions carry whatever IDs were current when they
were written. These cases make sure each one lands on a valid, current technique (or is dropped when
MITRE deprecated it), and that kill-chain ordering is defined for every tactic.
"""
from __future__ import annotations

import pytest

from ala.mitre.attack import default_db

DB = default_db()
TECHNIQUES = sorted(DB.techniques)
REVOKED = sorted(DB.revoked)
DEPRECATED = sorted(DB.deprecated)
TACTICS = [t["shortname"] for t in DB.tactics]


@pytest.mark.parametrize("tid", TECHNIQUES)
def test_current_technique_resolves_to_itself_and_maps_to_tactics(tid):
    t = DB.techniques[tid]
    assert DB.resolve(tid) == tid
    assert DB.resolve(tid.lower()) == tid                      # Sigma tags are lower case
    assert t["name"] and DB.technique_name(tid).endswith(t["name"])   # subs are "Parent: Sub"
    assert t["tactics"] and set(t["tactics"]) <= set(TACTICS)
    if t.get("sub") or "." in tid:
        parent = tid.split(".")[0]
        assert parent in DB.techniques, f"sub-technique {tid} without parent"
    techs, tacs = DB.normalize(*DB.normalize_tags([f"attack.{tid.lower()}"]))
    assert techs == [tid]
    assert set(tacs) <= set(t["tactics"]) or not tacs


@pytest.mark.parametrize("old", REVOKED)
def test_revoked_technique_resolves_to_a_current_one(old):
    new = DB.resolve(old)
    assert new is not None, f"{old} revoked but resolves to nothing"
    assert new in DB.techniques and new not in DB.revoked and new not in DB.deprecated
    assert new != old
    techs, _ = DB.normalize([old])
    assert techs == [new]


@pytest.mark.parametrize("dep", DEPRECATED)
def test_deprecated_technique_is_dropped_not_guessed(dep):
    assert DB.resolve(dep) is None
    techs, _ = DB.normalize([dep])
    assert techs == []


@pytest.mark.parametrize("shortname", TACTICS)
def test_every_tactic_has_an_id_name_and_kill_chain_position(shortname):
    tid = DB.tactic_id(shortname)
    assert tid and tid.startswith("TA")
    assert DB.tactic_name(tid) == DB.tactic_name(shortname)
    assert isinstance(DB.stage_index(shortname), int)
    with_tactic = [t for t, v in DB.techniques.items() if shortname in v["tactics"]]
    assert with_tactic, f"tactic {shortname} has no techniques"


def test_kill_chain_positions_are_unique_and_ordered():
    idx = [DB.stage_index(s) for s in TACTICS]
    assert len(set(idx)) == len(idx) and idx == sorted(idx)
