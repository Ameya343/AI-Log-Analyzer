"""Collection: file tailing with checkpoints and rotation, syslog over UDP and TCP, and pulling from
Splunk, Elasticsearch/OpenSearch and the Wazuh indexer (mocked HTTP) without re-reading ALA's own alerts."""
from __future__ import annotations

import gzip
import json
import os
import socket
import time

import httpx

from ala.config import ConnectorConfig
from ala.ingest.connectors import (FileConnector, IndexerConnector, Runner, SplunkConnector, SyslogListener,
                                   WazuhConnector, build_connector)


def _file_conn(store, paths, cid="files"):
    return FileConnector(ConnectorConfig(id=cid, type="file", source_type="linux", params={"paths": paths}), store)


def _lines(recs):
    return [r.payload for r in recs]


def test_file_tail_checkpoint_and_partial_lines(tmp_path, store):
    f = tmp_path / "auth.log"
    f.write_text("line1\nline2\npartial", encoding="utf-8")
    c = _file_conn(store, [str(f)])
    assert _lines(c.poll()) == ["line1", "line2"]
    c.commit()
    with open(f, "a", encoding="utf-8") as fh:
        fh.write(" done\nline4\n")
    c2 = _file_conn(store, [str(f)])  # restarted worker resumes from the stored checkpoint
    assert _lines(c2.poll()) == ["partial done", "line4"]
    c2.commit()
    assert _file_conn(store, [str(f)]).poll() == []


def test_uncommitted_batches_are_redelivered(tmp_path, store):
    f = tmp_path / "a.log"
    f.write_text("x1\nx2\n", encoding="utf-8")
    c = _file_conn(store, [str(f)])
    assert len(c.poll()) == 2  # processing "crashed" before commit
    assert len(_file_conn(store, [str(f)]).poll()) == 2  # at-least-once


def test_rotation_to_a_bigger_file_is_not_skipped(tmp_path, store):
    f = tmp_path / "app.log"
    f.write_text("old-1\nold-2\n", encoding="utf-8")
    c = _file_conn(store, [str(f)])
    c.poll()
    c.commit()
    os.replace(f, tmp_path / "app.log.1")
    f.write_text("new-1 with a much longer line than before\nnew-2\nnew-3\n", encoding="utf-8")
    assert _lines(c.poll()) == ["new-1 with a much longer line than before", "new-2", "new-3"]


def test_copytruncate_restarts_from_top(tmp_path, store):
    f = tmp_path / "t.log"
    f.write_text("a" * 40 + "\n" + "b" * 40 + "\n", encoding="utf-8")
    c = _file_conn(store, [str(f)])
    c.poll()
    c.commit()
    f.write_text("c\n", encoding="utf-8")  # truncated in place
    assert _lines(c.poll()) == ["c"]


def test_small_growing_file_is_not_reread(tmp_path, store):
    f = tmp_path / "s.log"
    f.write_text("a\n", encoding="utf-8")
    c = _file_conn(store, [str(f)])
    assert _lines(c.poll()) == ["a"]
    c.commit()
    with open(f, "a", encoding="utf-8") as fh:
        fh.write("b" * 300 + "\n")
    assert _lines(c.poll()) == ["b" * 300]


def test_gzip_archives_are_read_in_batches(tmp_path, store):
    gz = tmp_path / "old.log.gz"
    with gzip.open(gz, "wt", encoding="utf-8") as fh:
        for i in range(25):
            fh.write(f"g{i}\n")
    c = _file_conn(store, [str(tmp_path / "*.gz")])
    got = []
    for _ in range(5):
        batch = c.poll(limit=10)
        c.commit()
        got += _lines(batch)
        if not batch:
            break
    assert got == [f"g{i}" for i in range(25)]


def _free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait(listener, n, timeout=5.0):
    out, end = [], time.time() + timeout
    while len(out) < n and time.time() < end:
        out += listener.poll()
        time.sleep(0.02)
    return out


def test_syslog_udp_and_tcp_framing():
    cfg = ConnectorConfig(id="syslog", type="syslog", source_type="linux",
                          params={"udp_port": _free_port(socket.SOCK_DGRAM), "tcp_port": _free_port()})
    lst = SyslogListener(cfg, None)
    lst.start()
    try:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.sendto(b"<34>Nov 26 10:00:00 web-01 sshd[1]: Failed password for root", ("127.0.0.1", cfg.params["udp_port"]))
        udp.close()
        msg = b"<34>1 2026-11-26T10:00:00Z host app - - - hello"
        with socket.create_connection(("127.0.0.1", cfg.params["tcp_port"])) as t:
            t.sendall(str(len(msg)).encode() + b" " + msg)   # octet counting
            t.sendall(b"404 GET /missing from 10.0.0.5\n")   # newline framing that starts with digits
            t.sendall(b"<13>plain newline message\n")
        got = sorted(r.payload for r in _wait(lst, 4))
        assert got == sorted(["<34>Nov 26 10:00:00 web-01 sshd[1]: Failed password for root", msg.decode(),
                              "404 GET /missing from 10.0.0.5", "<13>plain newline message"])
        assert all(r.meta["sender_host"] == "127.0.0.1" for r in _wait(lst, 0, 0.1) or [])
    finally:
        lst.close()


def test_syslog_sender_rate_limit():
    cfg = ConnectorConfig(id="sl", type="syslog", params={"udp_port": _free_port(socket.SOCK_DGRAM),
                                                          "per_sender_per_minute": 5})
    lst = SyslogListener(cfg, None)
    lst.start()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for i in range(20):
            s.sendto(f"<13>msg {i}".encode(), ("127.0.0.1", cfg.params["udp_port"]))
        s.close()
        time.sleep(0.5)
        assert len(lst.poll()) <= 6 and lst.dropped >= 14
    finally:
        lst.close()


def test_splunk_pull_excludes_own_alerts_and_advances_index_time(store):
    seen = []

    def handler(req):
        seen.append(req)
        body = "\n".join(json.dumps({"result": {"_raw": f"event {i}", "index": "main", "_cd": f"1:{i}",
                                                "sourcetype": "linux_secure"}}) for i in range(3))
        return httpx.Response(200, text=body)
    cfg = ConnectorConfig(id="splunk", type="splunk", params={"url": "https://splunk.test:8089", "token": "t",
                                                              "search": "index=main", "lag_seconds": 0})
    c = SplunkConnector(cfg, store, transport=httpx.MockTransport(handler))
    recs = c.poll()
    form = dict(httpx.QueryParams(seen[-1].content.decode()))
    assert 'NOT index="ala"' in form["search"] and "_index_earliest=" in form["search"]
    assert len(recs) == 3 and recs[0].raw_event_id == "main:1:0"
    c.commit()
    assert store.get_checkpoint("splunk")["index_time"] > 0


def test_indexer_paging_with_search_after(store):
    pages = [[{"_index": "logs-1", "_id": "a", "_source": {"@timestamp": 1, "message": "m1"}, "sort": [1, "a"]},
              {"_index": "logs-1", "_id": "b", "_source": {"@timestamp": 2, "message": "m2"}, "sort": [2, "b"]}], []]
    bodies = []

    def handler(req):
        bodies.append(json.loads(req.content))
        return httpx.Response(200, json={"hits": {"hits": pages[min(len(bodies) - 1, 1)]}})
    cfg = ConnectorConfig(id="es", type="elastic", params={"url": "https://es.test:9200", "index": "logs-*",
                                                           "api_key": "k"})
    c = IndexerConnector(cfg, store, transport=httpx.MockTransport(handler))
    assert len(c.poll()) == 2
    c.commit()
    assert c.poll() == []
    assert bodies[1]["search_after"] == [2, "b"]
    assert {"prefix": {"_index": "ala-alerts"}} in bodies[0]["query"]["bool"]["must_not"]


def test_wazuh_defaults(store):
    seen = []
    t = httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(200, json={"hits": {"hits": []}}))[1])
    c = WazuhConnector(ConnectorConfig(id="wz", type="wazuh", params={"url": "https://wazuh.test:9200"}), store,
                       transport=t)
    c.poll()
    assert seen[-1].url.path == "/wazuh-alerts-*/_search"
    assert "timestamp" in json.dumps(json.loads(seen[-1].content)["sort"])


def test_runner_isolates_failing_sources(tmp_path, ctx):
    f = tmp_path / "ok.log"
    f.write_text("Nov 26 10:00:00 web-01 sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n")
    good = build_connector(ConnectorConfig(id="good", type="file", source_type="linux",
                                           params={"paths": [str(f)]}), ctx.store)
    bad = build_connector(ConnectorConfig(id="bad", type="elastic", params={"url": "https://es.test:9200"}),
                          ctx.store, transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    n = Runner(ctx, [bad, good]).run_once()
    assert n == 1 and ctx.store.get_checkpoint("good") and not ctx.store.get_checkpoint("bad")


def test_connectors_never_read_back_alerts_from_renamed_output_indexes(store):
    """An admin who renames ALA's alert indexes must not create an alert feedback loop."""
    from ala.config import OutputConfig
    from ala.ingest.connectors import build_connector
    outs = [OutputConfig(name="s", type="splunk_hec", url="https://s.test:8088", index="soc_ala"),
            OutputConfig(name="e", type="elastic", url="https://e.test:9200", index="soc-alerts"),
            OutputConfig(name="w", type="webhook", url="https://w.test/h", index="ignored; rm -rf /")]
    seen = []

    def handler(req):
        seen.append(req)
        if req.url.path.endswith("/export"):
            return httpx.Response(200, text="")
        return httpx.Response(200, json={"hits": {"hits": []}})
    t = httpx.MockTransport(handler)
    sp = build_connector(ConnectorConfig(id="sp", type="splunk", params={"url": "https://s.test:8089",
                                                                          "search": "index=ala_windows"}),
                         store, transport=t, outputs=outs)
    sp.poll()
    search = dict(httpx.QueryParams(seen[-1].content.decode()))["search"]
    assert 'NOT index="ala"' in search and 'NOT sourcetype="ala:alert"' in search   # despite "index=ala_windows"
    es = build_connector(ConnectorConfig(id="es2", type="elastic", params={"url": "https://e.test:9200"}),
                         store, transport=t, outputs=outs)
    es.poll()
    must_not = json.loads(seen[-1].content)["query"]["bool"]["must_not"]
    assert {"prefix": {"_index": "soc-alerts-default-"}} in must_not and {"prefix": {"_index": "ala-alerts"}} in must_not
    assert not any("rm -rf" in json.dumps(m) for m in must_not)
