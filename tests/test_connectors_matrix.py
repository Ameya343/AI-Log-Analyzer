"""Breadth tests for the collection/connectors component: file tailing across line endings, encodings,
blank lines, long-line limits, globs, multiple files, limit batching, gzip and rotation; plus the
build_connector type dispatch. Complements test_connectors.py (checkpoint resume, syslog framing, the
Splunk/indexer/Wazuh pull paths and the Runner)."""
from __future__ import annotations

import gzip

import pytest

from ala.config import ConnectorConfig
from ala.ingest.connectors import MAX_LINE, FileConnector, build_connector


def file_conn(store, paths, cid="files", source_type="linux"):
    return FileConnector(ConnectorConfig(id=cid, type="file", source_type=source_type, params={"paths": paths}), store)


def lines(recs):
    return [r.payload for r in recs]


# --------------------------------------------------------------------------- line endings & content
@pytest.mark.parametrize("sep", ["\n", "\r\n"])
def test_line_endings_stripped(tmp_path, store, sep):
    f = tmp_path / "a.log"
    f.write_bytes((sep.join(["one", "two", "three"]) + sep).encode())
    assert lines(file_conn(store, [str(f)]).poll()) == ["one", "two", "three"]


PAYLOADS = [
    "simple text",
    "Dec 24 10:00:00 host sshd[1]: Accepted password for alice",
    '{"ecs":"json","level":3}',
    "tab\tseparated\tvalues",
    "unicode café ☕ \u00e9 \u4e2d\u6587",
    "symbols !@#$%^&*()_+-=[]{}|;:,.<>?",
    "a" * 2000,
    "trailing spaces    ",
    "   leading spaces",
    "quote \"q\" and 'q'",
    "backslash \\ and /slash",
    "equals=sign key=value",
    "ipv6 fe80::1 and ipv4 10.0.0.1",
    "percent %s %d literal",
    "emoji 🔒🛡️ in a log",
]


@pytest.mark.parametrize("payload", PAYLOADS, ids=[p[:12] for p in PAYLOADS])
def test_payload_passes_through_unchanged(tmp_path, store, payload):
    f = tmp_path / "p.log"
    f.write_text(payload + "\n", encoding="utf-8")
    assert lines(file_conn(store, [str(f)]).poll()) == [payload]


@pytest.mark.parametrize("blank", ["", "   ", "\t", "  \t  "])
def test_blank_lines_are_skipped(tmp_path, store, blank):
    f = tmp_path / "b.log"
    f.write_text(f"real1\n{blank}\nreal2\n", encoding="utf-8")
    assert lines(file_conn(store, [str(f)]).poll()) == ["real1", "real2"]


def test_invalid_utf8_is_replaced_not_crashed(tmp_path, store):
    f = tmp_path / "bin.log"
    f.write_bytes(b"good line\n\xff\xfe bad bytes\n")
    out = lines(file_conn(store, [str(f)]).poll())
    assert out[0] == "good line" and len(out) == 2


# --------------------------------------------------------------------------- long lines
@pytest.mark.parametrize("length", [100, 1000, MAX_LINE - 1])
def test_lines_up_to_limit_pass(tmp_path, store, length):
    f = tmp_path / "long.log"
    f.write_text("x" * length + "\n", encoding="utf-8")
    assert len(lines(file_conn(store, [str(f)]).poll())[0]) == length


def test_overlong_line_is_never_emitted_unbounded(tmp_path, store):
    # a line longer than the read window has no newline within it, so it is withheld rather than
    # emitted - the connector never hands the pipeline an unbounded record (memory safety)
    f = tmp_path / "huge.log"
    f.write_text("y" * (MAX_LINE + 5000) + "\n", encoding="utf-8")
    out = lines(file_conn(store, [str(f)]).poll())
    assert all(len(line) <= MAX_LINE for line in out)


# --------------------------------------------------------------------------- partial lines
def test_partial_last_line_withheld_until_complete(tmp_path, store):
    f = tmp_path / "part.log"
    f.write_text("done\nincomplete", encoding="utf-8")
    c = file_conn(store, [str(f)])
    assert lines(c.poll()) == ["done"]
    c.commit()
    with open(f, "a", encoding="utf-8") as fh:
        fh.write(" now\n")
    c2 = file_conn(store, [str(f)])
    assert lines(c2.poll()) == ["incomplete now"]


# --------------------------------------------------------------------------- multiple files & globs
def test_multiple_explicit_paths(tmp_path, store):
    (tmp_path / "a.log").write_text("a1\na2\n", encoding="utf-8")
    (tmp_path / "b.log").write_text("b1\n", encoding="utf-8")
    out = set(lines(file_conn(store, [str(tmp_path / "a.log"), str(tmp_path / "b.log")]).poll()))
    assert out == {"a1", "a2", "b1"}


@pytest.mark.parametrize("pattern,expected", [
    ("*.log", {"x1", "y1"}),
    ("x.*", {"x1"}),
    ("?.log", {"x1", "y1"}),
])
def test_glob_patterns(tmp_path, store, pattern, expected):
    (tmp_path / "x.log").write_text("x1\n", encoding="utf-8")
    (tmp_path / "y.log").write_text("y1\n", encoding="utf-8")
    (tmp_path / "z.txt").write_text("z1\n", encoding="utf-8")
    assert set(lines(file_conn(store, [str(tmp_path / pattern)]).poll())) == expected


# --------------------------------------------------------------------------- limit batching
@pytest.mark.parametrize("limit", [1, 2, 3, 5, 10])
def test_limit_caps_and_remainder_follows(tmp_path, store, limit):
    f = tmp_path / "many.log"
    f.write_text("".join(f"line{i}\n" for i in range(10)), encoding="utf-8")
    c = file_conn(store, [str(f)])
    first = c.poll(limit=limit)
    assert len(first) == limit
    c.commit()
    rest = file_conn(store, [str(f)]).poll(limit=100)
    assert len(rest) == 10 - limit


# --------------------------------------------------------------------------- gzip
def test_gzip_is_read(tmp_path, store):
    f = tmp_path / "arch.log.gz"
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        fh.write("g1\ng2\ng3\n")
    assert lines(file_conn(store, [str(f)]).poll()) == ["g1", "g2", "g3"]


def test_gzip_not_reread_after_done(tmp_path, store):
    f = tmp_path / "arch.log.gz"
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        fh.write("g1\ng2\n")
    c = file_conn(store, [str(f)])
    assert len(c.poll()) == 2
    c.commit()
    assert file_conn(store, [str(f)]).poll() == []


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_gzip_batched(tmp_path, store, limit):
    f = tmp_path / "arch.log.gz"
    with gzip.open(f, "wt", encoding="utf-8") as fh:
        fh.write("".join(f"g{i}\n" for i in range(6)))
    c = file_conn(store, [str(f)])
    got = []
    for _ in range(10):
        batch = c.poll(limit=limit)
        if not batch:
            break
        got += lines(batch)
        c.commit()
        c = file_conn(store, [str(f)])
    assert got == [f"g{i}" for i in range(6)]


# --------------------------------------------------------------------------- rotation
def test_rotation_new_bigger_file_from_top(tmp_path, store):
    f = tmp_path / "r.log"
    f.write_text("old1\nold2\n", encoding="utf-8")
    c = file_conn(store, [str(f)])
    assert lines(c.poll()) == ["old1", "old2"]
    c.commit()
    f.write_text("brand\nnew\ncontents\n", encoding="utf-8")   # replaced: smaller offset -> from top
    c2 = file_conn(store, [str(f)])
    assert lines(c2.poll()) == ["brand", "new", "contents"]


# --------------------------------------------------------------------------- empty / missing
def test_empty_file(tmp_path, store):
    f = tmp_path / "e.log"
    f.write_text("", encoding="utf-8")
    assert file_conn(store, [str(f)]).poll() == []


def test_missing_path_is_ignored(tmp_path, store):
    assert file_conn(store, [str(tmp_path / "nope.log")]).poll() == []


def test_meta_carries_file_path(tmp_path, store):
    f = tmp_path / "m.log"
    f.write_text("x\n", encoding="utf-8")
    rec = file_conn(store, [str(f)]).poll()[0]
    assert rec.meta.get("file") == str(f)


@pytest.mark.parametrize("stype", ["linux", "windows", "cisco_asa", "paloalto"])
def test_source_type_propagates(tmp_path, store, stype):
    f = tmp_path / "s.log"
    f.write_text("x\n", encoding="utf-8")
    rec = file_conn(store, [str(f)], source_type=stype).poll()[0]
    assert rec.source_type == stype


# --------------------------------------------------------------------------- build_connector dispatch
@pytest.mark.parametrize("ctype,clsname", [
    ("file", "FileConnector"), ("syslog", "SyslogListener"), ("splunk", "SplunkConnector"),
    ("elastic", "IndexerConnector"), ("opensearch", "IndexerConnector"), ("wazuh", "WazuhConnector"),
    ("pcap", "PcapFolderConnector"),
])
def test_build_dispatches_to_class(store, ctype, clsname):
    cfg = ConnectorConfig(id="c", type=ctype, source_type="linux", params={"paths": []})
    conn = build_connector(cfg, store)
    assert type(conn).__name__ == clsname


@pytest.mark.parametrize("ctype", ["aws", "azure", "gcp", "okta", "github", "google_workspace", "oci", "ibm",
                                   "alibaba"])
def test_cloud_types_are_routable(store, ctype):
    from ala.cloud.connectors import CLOUD_CONNECTORS
    assert ctype in CLOUD_CONNECTORS         # build_connector routes these to the cloud registry


@pytest.mark.parametrize("ctype", ["", "unknown", "FILES", "elasticsearch", "s3", "sql"])
def test_unknown_type_rejected(store, ctype):
    cfg = ConnectorConfig(id="c", type=ctype, params={})
    with pytest.raises(ValueError):
        build_connector(cfg, store)


def test_build_sets_exclude_from_outputs(store):
    cfg = ConnectorConfig(id="c", type="file", source_type="linux", params={"paths": []})
    conn = build_connector(cfg, store, outputs=None)
    assert hasattr(conn, "exclude")


@pytest.mark.parametrize("ctype", ["file", "SPLUNK", "Elastic", "WAZUH"])
def test_type_is_case_insensitive(store, ctype):
    cfg = ConnectorConfig(id="c", type=ctype, source_type="linux", params={"paths": []})
    build_connector(cfg, store)              # must not raise on case variants


# --------------------------------------------------------------------------- extra breadth
MORE_PAYLOADS = [
    "kv a=1 b=2 c=3", "csv,one,two,three", "null\x00byte-ish", "JSON {\"a\": [1,2,3]}",
    "<13>Dec 24 host app: pri", "KEY=\"value with spaces\"", "nested {outer {inner}}", "0123456789" * 50,
    "mixed CASE Text", "path C:\\Windows\\System32", "url https://x.example/a?b=c", "hex 0xDEADBEEF",
]


@pytest.mark.parametrize("payload", MORE_PAYLOADS, ids=[p[:10] for p in MORE_PAYLOADS])
def test_more_payloads_pass_through(tmp_path, store, payload):
    f = tmp_path / "m2.log"
    f.write_text(payload.replace("\x00", "") + "\n", encoding="utf-8")
    assert lines(file_conn(store, [str(f)]).poll()) == [payload.replace("\x00", "")]


def test_commit_is_idempotent(tmp_path, store):
    f = tmp_path / "c.log"
    f.write_text("a\nb\n", encoding="utf-8")
    c = file_conn(store, [str(f)])
    c.poll()
    c.commit()
    c.commit()                                # a second commit must not error or change state
    assert file_conn(store, [str(f)]).poll() == []


def test_repoll_without_commit_redelivers(tmp_path, store):
    f = tmp_path / "r2.log"
    f.write_text("a\nb\n", encoding="utf-8")
    c = file_conn(store, [str(f)])
    assert len(c.poll()) == 2
    c2 = file_conn(store, [str(f)])           # no commit: a fresh worker sees the same lines
    assert len(c2.poll()) == 2


@pytest.mark.parametrize("n", [1, 5, 20, 100])
def test_exact_line_count(tmp_path, store, n):
    f = tmp_path / "n.log"
    f.write_text("".join(f"l{i}\n" for i in range(n)), encoding="utf-8")
    assert len(file_conn(store, [str(f)]).poll(limit=1000)) == n


def test_two_gzip_files_both_read(tmp_path, store):
    for name, body in (("a.log.gz", "a1\na2\n"), ("b.log.gz", "b1\n")):
        with gzip.open(tmp_path / name, "wt", encoding="utf-8") as fh:
            fh.write(body)
    out = set(lines(file_conn(store, [str(tmp_path / "*.log.gz")]).poll()))
    assert out == {"a1", "a2", "b1"}


def test_append_after_commit_reads_only_new(tmp_path, store):
    f = tmp_path / "ap.log"
    f.write_text("first\n", encoding="utf-8")
    c = file_conn(store, [str(f)])
    c.poll()
    c.commit()
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("second\nthird\n")
    assert lines(file_conn(store, [str(f)]).poll()) == ["second", "third"]
