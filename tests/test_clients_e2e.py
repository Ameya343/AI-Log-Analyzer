"""End-to-end tests of the non-Python clients against a real ALA server (uvicorn on a free localhost port):
the Rust fast path, the Go agent and the Java SDK. Each test is skipped when its toolchain or binary is
missing, so the Python suite still runs anywhere.
"""
from __future__ import annotations

import gzip
import json
import os
import shutil
import socket
import subprocess  # nosec B404 - runs the locally built client binaries only
import threading
import time
from datetime import timedelta
from pathlib import Path

import pytest

from conftest import build_ctx

ROOT = Path(__file__).resolve().parent.parent
EXE = ".exe" if os.name == "nt" else ""
RUST_BIN = ROOT / "clients" / "rust" / "ala-fastpath" / "target" / "release" / f"ala-fastpath{EXE}"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    """A real ALA API server with an ingest token and an analyst token."""
    import uvicorn

    from ala.api.app import create_app
    from ala.api.auth import new_token, token_hash
    from ala.util.timeutil import to_iso, utcnow

    ctx = build_ctx(tmp_path_factory.mktemp("live"))
    tokens = {}
    for name, roles in (("ingest", ["ingest"]), ("analyst", ["analyst"]), ("admin", ["admin"])):
        tok = new_token()
        ctx.store.create_token(tenant_id="default", name=f"e2e-{name}", token_hash=token_hash(ctx, tok), roles=roles,
                               created_by="test", expires_at=to_iso(utcnow() + timedelta(days=1)))
        tokens[name] = tok
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(ctx), host="127.0.0.1", port=port, log_level="warning"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    assert server.started, "ALA test server did not start"
    yield {"ctx": ctx, "url": f"http://127.0.0.1:{port}", "tokens": tokens}
    server.should_exit = True
    th.join(timeout=10)
    ctx.close()


def _source(ctx, source_id: str) -> dict | None:
    return next((r for r in ctx.store.list_source_health("default") if r["source_id"] == source_id), None)


def _wait(pred, seconds: float = 20.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.2)
    return pred()


def brute_force_log(ip: str = "203.0.113.50", user: str = "root", minute: int = 10) -> list[str]:
    lines = [f"Dec 22 10:{minute:02d}:{i:02d} bastion sshd[{4000 + i}]: Failed password for {user} from {ip} port "
             f"{50000 + i} ssh2" for i in range(12)]
    lines.append(f"Dec 22 10:{minute:02d}:30 bastion sshd[4100]: Accepted password for {user} from {ip} port 50100 ssh2")
    lines.append(f"Dec 22 10:{minute:02d}:31 bastion sudo:     {user} : TTY=pts/0 ; PWD=/root ; USER=root ; "
                 "COMMAND=/usr/bin/cat /etc/shadow")
    lines.append(f"Dec 22 10:{minute:02d}:32 ns1 named[77]: client 10.0.0.9#5353 (evil.example): query: evil.example IN A +")
    return lines


# ---------------------------------------------------------------------- Rust
rust = pytest.mark.skipif(not RUST_BIN.exists(), reason="Rust fast path not built (cargo build --release)")


@rust
def test_rust_fastpath_ships_to_ala(live, tmp_path):
    log = tmp_path / "auth.log"
    apache = "[Tue Dec 22 10:00:00.000 2026] [core:error] [pid 1] AH00126: Invalid URI in request GET /..%2f HTTP/1.1"
    log.write_text("\n".join([apache] + brute_force_log()) + "\n", encoding="utf-8")   # a raw line starting with [
    env = {**os.environ, "ALA_TOKEN": live["tokens"]["ingest"]}
    out = subprocess.run([str(RUST_BIN), "ship", "--url", live["url"], "--file", str(log), "--source", "rust-e2e",  # nosec B603
                          "--max-retries", "2"], env=env, capture_output=True, timeout=120)
    assert out.returncode == 0, out.stderr.decode()
    stats = json.loads(out.stderr.decode().strip().splitlines()[-1])
    assert stats["lines"] == 16 and stats["ecs"] == 14 and stats["forwarded"] == 2      # DNS + Apache go to ALA raw
    # the Apache line is not syslog: ALA keeps it in quarantine for review (failed=1) instead of rejecting the batch
    assert stats["accepted"] == 16 and stats["failed"] == 1
    quarantined = [q for q in live["ctx"].store.list_quarantine("default", 50) if q["source_id"] == "https:rust-e2e"]
    assert any(b"AH00126" in live["ctx"].keys.decrypt("default", q["raw"]) for q in quarantined)   # encrypted at rest
    ctx = live["ctx"]
    src = _source(ctx, "https:rust-e2e")
    assert src and src["events_total"] >= 15 and src["parse_failures"] >= 1
    dets = ctx.store.list_detections("default", limit=200)
    rules = {r for d in dets for r in d.rule_ids}
    assert any("ssh" in r and ("brute" in r or "spray" in r) for r in rules), rules
    assert any(d.entity_value == "203.0.113.50" or "root" in str(d.entity_value) for d in dets)


@rust
def test_rust_fastpath_refuses_bad_token_and_plain_http(live, tmp_path):
    log = tmp_path / "a.log"
    log.write_text("Dec 22 10:00:00 h sshd[1]: Accepted password for a from 1.2.3.4 port 22 ssh2\n", encoding="utf-8")
    bad = subprocess.run([str(RUST_BIN), "ship", "--url", live["url"], "--file", str(log), "--max-retries", "0"],  # nosec B603
                         env={**os.environ, "ALA_TOKEN": "ala_not-a-real-token"}, capture_output=True, timeout=60)
    assert bad.returncode != 0 and b"HTTP 401" in bad.stderr
    clear = subprocess.run([str(RUST_BIN), "ship", "--url", "http://10.1.2.3:8443", "--file", str(log)],  # nosec B603
                           env={**os.environ, "ALA_TOKEN": "x"}, capture_output=True, timeout=60)
    assert clear.returncode != 0 and b"https" in clear.stderr
    analyst = subprocess.run([str(RUST_BIN), "ship", "--url", live["url"], "--file", str(log), "--max-retries", "0"],  # nosec B603
                             env={**os.environ, "ALA_TOKEN": live["tokens"]["analyst"]}, capture_output=True, timeout=60)
    assert analyst.returncode != 0 and b"HTTP 403" in analyst.stderr       # analysts cannot ingest


@rust
def test_rust_fastpath_follow_resume_and_truncate(live, tmp_path):
    log, state = tmp_path / "follow.log", tmp_path / "follow.state"
    log.write_text("Dec 22 09:00:00 h sshd[1]: Accepted password for old from 1.2.3.4 port 22 ssh2\n", encoding="utf-8")
    env = {**os.environ, "ALA_TOKEN": live["tokens"]["ingest"]}
    cmd = [str(RUST_BIN), "ship", "--url", live["url"], "--file", str(log), "--follow", "--state", str(state),
           "--source", "rust-follow", "--linger-ms", "200"]
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # nosec B603
    try:
        time.sleep(1.0)                       # starts at the end: the existing line is not re-sent
        with log.open("a", encoding="utf-8") as f:
            for i in range(5):
                f.write(f"Dec 22 10:00:0{i} h sshd[{i}]: Accepted password for u{i} from 1.2.3.{i + 1} port 22 ssh2\n")
        ctx = live["ctx"]
        assert _wait(lambda: (_source(ctx, "https:rust-follow") or {}).get("events_total", 0) >= 5)
        assert (_source(ctx, "https:rust-follow") or {})["events_total"] == 5
        log.write_text("Dec 22 11:00:00 h sshd[9]: Accepted password for t from 1.2.3.9 port 22 ssh2\n", encoding="utf-8")
        assert _wait(lambda: (_source(ctx, "https:rust-follow") or {}).get("events_total", 0) >= 6)   # truncated
        # the shipper notes its position after the server's answer; stopping it in between would only send the line again
        _wait(lambda: state.read_text(encoding="utf-8").split()[0] == str(log.stat().st_size), 10)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    saved = state.read_text(encoding="utf-8").split()
    assert int(saved[0]) == log.stat().st_size                                   # position remembered


@rust
def test_rust_fastpath_stdin_with_redaction(live):
    lines = ["Dec 22 10:00:00 app1 app[1]: login password=hunter2 for alice", "",
             "Dec 22 10:00:01 h sshd[1]: Accepted password for a from 1.2.3.4 port 22 ssh2"]
    out = subprocess.run([str(RUST_BIN), "ship", "--url", live["url"], "--stdin", "--redact", "--source", "rust-stdin",  # nosec B603
                          "--max-retries", "1"], input="\n".join(lines).encode(), capture_output=True, timeout=60,
                         env={**os.environ, "ALA_TOKEN": live["tokens"]["ingest"]})
    assert out.returncode == 0, out.stderr.decode()
    ctx = live["ctx"]
    assert _wait(lambda: (_source(ctx, "https:rust-stdin") or {}).get("events_total", 0) >= 2)
    evs = ctx.store.search_events("default", host="app1", limit=10)
    assert evs and all("hunter2" not in json.dumps(e) for e in evs)
    assert any("password=***" in json.dumps(e) for e in evs)


# ---------------------------------------------------------------------- Go
GO_BIN = ROOT / "clients" / "go" / "ala-agent" / "bin" / f"ala-agent{EXE}"
go = pytest.mark.skipif(not GO_BIN.exists(), reason="Go agent not built (cd clients/go/ala-agent && go build -o bin/)")


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _api(live, path: str, token: str = "analyst"):
    import httpx
    r = httpx.get(live["url"] + path, headers={"Authorization": f"Bearer {live['tokens'][token]}"}, timeout=10)
    r.raise_for_status()
    return r.json()


@go
def test_go_agent_tails_listens_and_heartbeats(live, tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Dec 22 09:00:00 h sshd[1]: Accepted password for old from 1.2.3.4 port 22 ssh2\n", encoding="utf-8")
    udp = _free_udp_port()
    cfg = {"url": live["url"], "agent": "go-e2e", "state_dir": str(tmp_path / "state"), "linger_ms": 100,
           "poll_ms": 100, "heartbeat_s": 5,
           "files": [{"path": str(log), "type": "syslog", "source": "go-e2e"}],
           "syslog": {"udp": f"127.0.0.1:{udp}", "source": "go-e2e-syslog"}}
    (tmp_path / "agent.json").write_text(json.dumps(cfg), encoding="utf-8")
    proc = subprocess.Popen([str(GO_BIN), "-config", str(tmp_path / "agent.json")],  # nosec B603
                            env={**os.environ, "ALA_TOKEN": live["tokens"]["ingest"]},
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    ctx = live["ctx"]
    try:
        assert _wait(lambda: any(a["agent"] == "go-e2e" for a in _api(live, "/api/v1/agents"))), "no heartbeat"
        apache = "[Tue Dec 22 10:00:00.000 2026] [core:error] [pid 1] AH00126: Invalid URI"
        lines = [apache] + brute_force_log(ip="198.51.100.77", user="oracle", minute=20)
        with log.open("a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"<38>Dec 22 10:21:00 web2 sshd[77]: Accepted publickey for deploy from 10.0.0.8 port 5022 ssh2",
                     ("127.0.0.1", udp))
        assert _wait(lambda: ((_source(ctx, "https:go-e2e") or {}).get("events_total", 0)
                              + (_source(ctx, "https:go-e2e") or {}).get("parse_failures", 0)) >= len(lines))
        assert _wait(lambda: (_source(ctx, "https:go-e2e-syslog") or {}).get("events_total", 0) >= 1)
        src = _source(ctx, "https:go-e2e")
        assert src["events_total"] == len(lines) - 1 and src["parse_failures"] == 1     # the old line was not sent
        assert _wait(lambda: any(d.entity_value == "198.51.100.77" or "oracle" in str(d.entity_value)
                                 for d in ctx.store.list_detections("default", limit=500)))
        def agent():
            return next(a for a in _api(live, "/api/v1/agents") if a["agent"] == "go-e2e")
        assert _wait(lambda: agent()["shipped_lines"] >= len(lines) + 1, 12)     # the next heartbeat counts them
        a = agent()
        assert a["state"] == "ok" and a["version"] and a["interval_s"] == 5 and a["os"]
        assert any(f["path"] == str(log) and f["offset"] > 0 for f in a["files"]) and a["listeners"]
        assert a["sent_by"] == "token:e2e-ingest"
        assert _api(live, "/api/v1/orchestrator/status")["agents"]["total"] >= 1
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    assert (tmp_path / "state" / "state.json").exists()


@go
def test_go_agent_masks_secrets_as_ala_does(tmp_path):
    """The agent has its own copy of ALA's filter: what it sends must be what the original makes of the same lines."""
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from ala.security.redact import redact_secrets
    from test_redact import lines_for_clients
    sent: list[str] = []

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            lines = json.loads(gzip.decompress(self.rfile.read(int(self.headers["Content-Length"]))))
            sent.extend(lines)
            answer = json.dumps({"accepted": len(lines), "events": len(lines), "failed": 0, "detections": 0}).encode()
            self.send_response(202)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass
    lines = lines_for_clients()
    (tmp_path / "app.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    with HTTPServer(("127.0.0.1", 0), Receiver) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cfg = {"url": f"http://127.0.0.1:{server.server_port}", "agent": "go-redact", "state_dir": str(tmp_path / "state"),
               "redact": True, "files": [{"path": str(tmp_path / "app.log"), "from_start": True}]}
        (tmp_path / "agent.json").write_text(json.dumps(cfg), encoding="utf-8")
        out = subprocess.run([str(GO_BIN), "-config", str(tmp_path / "agent.json"), "-once"], capture_output=True,  # nosec B603
                             env={**os.environ, "ALA_TOKEN": "not-checked-here"}, timeout=60)
        server.shutdown()
    assert out.returncode == 0, out.stderr.decode()
    assert len(sent) == len(lines)
    assert [(x, redact_secrets(x), y) for x, y in zip(lines, sent) if y != redact_secrets(x)] == []


def test_agent_heartbeat_api_rules(live):
    import httpx
    url = live["url"] + "/api/v1/agents/heartbeat"
    body = {"agent": "hb-test", "hostname": "h", "os": "linux", "version": "0.1.0", "interval_s": 30,
            "started_at": "2026-12-22T00:00:00Z", "shipped_lines": 0, "shipped_batches": 0, "send_errors": 0,
            "spool_files": 0, "spool_bytes": 0}
    hdr = {"Authorization": f"Bearer {live['tokens']['ingest']}"}
    assert httpx.post(url, json=body, headers=hdr, timeout=10).status_code == 200
    assert httpx.post(url, json={**body, "agent": "../x"}, headers=hdr, timeout=10).status_code == 422
    assert httpx.post(url, json={**body, "interval_s": 1}, headers=hdr, timeout=10).status_code == 422
    analyst = {"Authorization": f"Bearer {live['tokens']['analyst']}"}
    assert httpx.post(url, json=body, headers=analyst, timeout=10).status_code == 403     # only ingest tokens
    assert httpx.get(live["url"] + "/api/v1/agents", headers=hdr, timeout=10).status_code == 403   # ingest can't read
    row = next(a for a in _api(live, "/api/v1/agents") if a["agent"] == "hb-test")
    assert row["state"] == "ok" and row["interval_s"] == 30
    sh = _source(live["ctx"], "agent:hb-test")
    assert sh["expected_interval_s"] == 30 and sh["source_type"] == "agent"


# ---------------------------------------------------------------------- Java
JAVA_DIR = ROOT / "clients" / "java" / "ala-sdk"


def _jdk_bin() -> Path | None:
    """The bin directory of a JDK 21 or newer (an old JRE is often first on PATH)."""
    homes = [os.environ.get("ALA_JAVA_HOME"), os.environ.get("JAVA_HOME")]
    homes += sorted(map(str, Path("C:/Program Files/Eclipse Adoptium").glob("jdk-*")), reverse=True)
    found = shutil.which("javac")
    dirs = [Path(h) / "bin" for h in homes if h] + ([Path(found).parent] if found else [])
    for d in dirs:
        javac = d / f"javac{EXE}"
        if javac.exists():
            out = subprocess.run([str(javac), "-version"], capture_output=True, text=True, timeout=60)  # nosec B603
            words = (out.stdout + out.stderr).split()
            if len(words) > 1 and words[1].split(".")[0].isdigit() and int(words[1].split(".")[0]) >= 21:
                return d
    return None


JDK = _jdk_bin()
java = pytest.mark.skipif(JDK is None, reason="no JDK 21+ found (set ALA_JAVA_HOME)")


@pytest.fixture(scope="module")
def java_classes(tmp_path_factory) -> str:
    out = tmp_path_factory.mktemp("java-classes")
    src = sorted(str(p) for d in ("main", "test") for p in (JAVA_DIR / "src" / d).rglob("*.java"))
    r = subprocess.run([str(JDK / f"javac{EXE}"), "--release", "21", "-encoding", "UTF-8", "-Xlint:all",  # nosec B603
                        "-Werror", "-d", str(out), *src], capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    return str(out)


def _java(classes: str, *args: str, env: dict | None = None, main: str = "ala.sdk.Cli"):
    return subprocess.run([str(JDK / f"java{EXE}"), "-Dstdout.encoding=UTF-8", "-Dfile.encoding=UTF-8", "-cp",  # nosec B603
                           classes, main, *args], env={**os.environ, **(env or {})}, capture_output=True, timeout=120)


@java
def test_java_self_test(java_classes):
    r = _java(java_classes, main="ala.sdk.SelfTest")
    assert r.returncode == 0, r.stdout.decode("utf-8", "replace")
    assert b"0 failed" in r.stdout


def _signed_alerts(ctx) -> list[dict]:
    """Alerts signed by ALA's own code, with content that is easy to encode differently in another language."""
    from ala.output.alerts import sign_alert
    docs = []
    for i, extra in enumerate([
            {"message": "plain ascii"},
            {"message": "\u00fcn\u00efc\u00f6d\u00e9 \U0001f600 \u2028 \x01\x7f \"quote\" back\\slash"},
            {"\U0001f600": 1, "\uffff": 2, "\ue000": 3, "a": 4},                    # code-point key order
            {"numbers": [1e16, 1e-05, 0.1 + 0.2, 5e-324, -0.0, 100.0, 12345678901234567890, 87.5]},
            {"nested": {"z": [None, True, {"b": [], "a": {}}], "a": ""}}]):
        docs.append(sign_alert({"@timestamp": "2026-12-22T10:00:00.000Z", "event": {"id": f"det-{i}", "severity": 87.25},
                                "ala": {"tenant": "default", "type": "detection"}, **extra}, ctx.keys))
    return docs


@java
def test_java_verifies_alerts_signed_by_ala(live, java_classes, tmp_path):
    ctx = live["ctx"]
    from ala.util.jsonutil import dumps
    docs = _signed_alerts(ctx)
    key = tmp_path / "tenant.pem"
    key.write_text(ctx.keys.public_key_pem("default"), encoding="utf-8")
    good = tmp_path / "alerts.ndjson"
    good.write_text("\n".join(dumps(d) for d in docs) + "\n", encoding="utf-8")
    r = _java(java_classes, "verify-alerts", "--key", str(key), str(good))
    res = json.loads(r.stdout.decode("utf-8"))
    assert r.returncode == 0 and res["valid"] == len(docs) and res["invalid"] == 0, res
    assert res["key_id"] == ctx.keys.key_id("default")

    changed = [json.loads(dumps(d)) for d in docs]
    changed[0]["message"] = "plain asciI"
    changed[1]["event"]["severity"] = 1
    changed[2]["ala"]["tenant"] = "other"
    bad = tmp_path / "changed.ndjson"
    bad.write_text("\n".join(dumps(d) for d in changed) + "\n", encoding="utf-8")
    r = _java(java_classes, "verify-alerts", "--key", str(key), str(bad))
    res = json.loads(r.stdout.decode("utf-8"))
    assert r.returncode == 1 and [x["valid"] for x in res["results"]] == [False, False, False, True, True]

    other = tmp_path / "other.pem"                     # another tenant's key proves nothing about these alerts
    other.write_text(ctx.keys.public_key_pem("other-tenant"), encoding="utf-8")
    assert _java(java_classes, "verify-alerts", "--key", str(other), str(good)).returncode == 1


def _tls_terminator(port: int):
    """ALA posts webhooks to https only, so a receiver sits behind a TLS terminator. This stands in for one: it
    hands ALA's exact headers and bytes on to the plain-http receiver on this machine."""
    import httpx

    class Terminator(httpx.BaseTransport):
        def handle_request(self, request):
            assert request.url.scheme == "https"
            hdrs = {k: v for k, v in request.headers.items() if k.lower().startswith(("x-ala-", "content-type"))}
            r = httpx.post(f"http://127.0.0.1:{port}{request.url.path}", content=request.read(), headers=hdrs, timeout=30)
            return httpx.Response(r.status_code)
    return Terminator()


@java
def test_java_receives_alas_real_webhook(live, java_classes, tmp_path):
    from ala.output.writers import WebhookWriter, WriteError
    ctx = live["ctx"]

    def writer(port: int, secret: str) -> WebhookWriter:
        return WebhookWriter("java", f"https://127.0.0.1:{port}/ala", secret=secret, allow_private=True,
                             transport=_tls_terminator(port))
    (tmp_path / "k.pem").write_text(ctx.keys.public_key_pem("default"), encoding="utf-8")
    (tmp_path / "secret").write_text("e2e-webhook-secret-0123456789", encoding="utf-8")
    proc = subprocess.Popen([str(JDK / f"java{EXE}"), "-Dstdout.encoding=UTF-8", "-cp", java_classes,  # nosec B603
                             "ala.sdk.Cli", "webhook-receiver", "--port", "0", "--secret-file",
                             str(tmp_path / "secret"), "--key", str(tmp_path / "k.pem"), "--max", "3"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        port = json.loads(proc.stdout.readline())["listening"]
        docs = _signed_alerts(ctx)
        writer(port, "e2e-webhook-secret-0123456789").write(docs)
        with pytest.raises(WriteError, match="401"):                                    # wrong shared secret
            writer(port, "not-the-right-secret-000").write(docs)
        docs[0]["message"] = "changed after signing"
        with pytest.raises(WriteError, match="422"):                     # right secret, but the alert was altered
            writer(port, "e2e-webhook-secret-0123456789").write(docs)
        out, _ = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
    first, second, third = (json.loads(x) for x in out.decode("utf-8").splitlines())
    assert first == {"hmac": True, "alerts": len(docs), "signatures_valid": len(docs)}
    assert second["hmac"] is False
    assert third["hmac"] is True and third["signatures_valid"] == len(docs) - 1


@java
def test_java_client_against_live_ala(live, java_classes, tmp_path):
    ctx = live["ctx"]
    log = tmp_path / "auth.log"
    log.write_text("\n".join(brute_force_log(ip="192.0.2.99", user="javauser", minute=40)) + "\n", encoding="utf-8")
    url = ["--url", live["url"]]

    def call(token: str, *args: str) -> object:
        r = _java(java_classes, *args, env={"ALA_TOKEN": live["tokens"][token]})
        assert r.returncode == 0, r.stderr.decode("utf-8", "replace")
        assert live["tokens"][token].encode() not in r.stdout + r.stderr
        return json.loads(r.stdout.decode("utf-8"))

    sent = call("ingest", "ingest", *url, "--type", "syslog", "--source", "java-e2e", str(log))
    assert sent["accepted"] == 15 and sent["failed"] == 0
    assert _source(ctx, "https:java-e2e")["events_total"] == 15
    incs = call("analyst", "incidents", *url, "--status", "all", "--limit", "200")
    mine = [i for i in incs if "192.0.2.99" in json.dumps(i) or "javauser" in json.dumps(i)]
    assert mine, "no incident for the attack the Java client sent"

    # the incident as a signed alert, verified offline in Java with the tenant key fetched over the API
    alert = call("analyst", "signed-incident", *url, mine[0]["id"])
    (tmp_path / "i.json").write_text(json.dumps(alert, ensure_ascii=False), encoding="utf-8")
    (tmp_path / "i.pem").write_text(call("analyst", "public-key", *url)["public_key_pem"], encoding="utf-8")
    assert _java(java_classes, "verify-alerts", "--key", str(tmp_path / "i.pem"), str(tmp_path / "i.json")).returncode == 0

    ans = call("analyst", "ask", *url, "--mode", "rules", "which", "incidents", "are", "open?")
    assert ans["answer"] and ans["thread_id"]
    assert "agents" in call("analyst", "status", *url)

    denied = _java(java_classes, "incidents", *url, env={"ALA_TOKEN": live["tokens"]["ingest"]})
    assert denied.returncode == 1 and json.loads(denied.stderr)["status"] == 403     # an ingest token cannot read
