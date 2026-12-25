"""Admin e-mail and chat alerts, breach notices, and alert write-back to Splunk, Elastic/OpenSearch and
Wazuh: formats, escaping, rate limiting with digests, signing, SSRF checks, retry and spooling."""
from __future__ import annotations

import email
import hashlib
import hmac
import json
import socket
import socketserver
import threading

import httpx
import pytest

from ala.notify.channels import ChannelError, EmailChannel, SlackChannel, TeamsChannel, WebhookChannel
from ala.notify.router import Notifier
from ala.output.alerts import detection_alert, incident_alert, sign_alert, verify_alert
from ala.output.writers import BulkWriter, FileWriter, SplunkHECWriter, WazuhSyslogWriter, WriteError, WriterPool
from ala.security.netguard import UnsafeURL

PUBLIC = "https://203.0.113.10"  # documentation range: treated as public, never resolved


# ------------------------------------------------------------- fake SMTP
class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        w = lambda s: self.wfile.write((s + "\r\n").encode())  # noqa: E731
        w("220 fake ESMTP")
        rcpts, data_mode, buf = [], False, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if data_mode:
                if text == ".":
                    self.server.messages.append((rcpts, "\r\n".join(buf)))
                    data_mode, buf, rcpts = False, [], []
                    w("250 queued")
                else:
                    buf.append(text[1:] if text.startswith("..") else text)
                continue
            cmd = text.upper()
            if cmd.startswith(("EHLO", "HELO")):
                w("250-fake")
                w("250 8BITMIME")
            elif cmd.startswith("MAIL FROM"):
                w("250 ok")
            elif cmd.startswith("RCPT TO"):
                rcpts.append(text.split(":", 1)[1].strip().strip("<>"))
                w("250 ok")
            elif cmd == "DATA":
                data_mode = True
                w("354 go ahead")
            elif cmd == "QUIT":
                w("221 bye")
                return
            else:
                w("250 ok")


@pytest.fixture
def smtp_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SMTPHandler)
    srv.messages = []
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _mail(raw: str) -> email.message.Message:
    return email.message_from_string(raw)


def test_email_channel_delivers_and_blocks_header_injection(smtp_server):
    ch = EmailChannel("127.0.0.1", smtp_server.server_address[1], starttls=False, sender="ala@corp.test")
    ch.send(["soc@corp.test"], "Alert\r\nBcc: attacker@evil.test", "body text", "<p>body</p>")
    rcpts, raw = smtp_server.messages[-1]
    assert rcpts == ["soc@corp.test"]
    msg = _mail(raw)
    assert msg["Bcc"] is None and "attacker" not in (msg["To"] or "")
    assert msg["Subject"].startswith("Alert")
    with pytest.raises(ChannelError):
        EmailChannel("127.0.0.1", 1, starttls=False, timeout=1).send(["x@y.test"], "s", "t")


def _notifier(ctx, smtp_server, **notify):
    ctx.store.update_tenant("default", settings={**ctx.tenant_settings("default"), "notify": notify})
    ch = EmailChannel("127.0.0.1", smtp_server.server_address[1], starttls=False)
    return Notifier(ctx, email=ch, transport=httpx.MockTransport(lambda r: httpx.Response(200)))


def test_incident_email_is_escaped_and_severity_filtered(sim_ctx, smtp_server):
    n = _notifier(sim_ctx, smtp_server, email={"recipients": ["soc@corp.test"], "min_severity": "high"})
    incs = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"]
    crit = next(i for i in incs if i.severity == "critical")
    crit.title = "<img src=x onerror=alert(1)> evil title"
    n.incident(crit, is_new=True)
    _, raw = smtp_server.messages[-1]
    msg = _mail(raw)
    html_part = next(p for p in msg.walk() if p.get_content_type() == "text/html").get_payload(decode=True).decode()
    assert "<img src=x" not in html_part and "&lt;img src=x" in html_part
    text_part = next(p for p in msg.walk() if p.get_content_type() == "text/plain").get_payload(decode=True).decode()
    assert "Open in ALA" in text_part and "confidential" in text_part
    before = len(smtp_server.messages)
    low = next((i for i in incs if i.severity in ("low", "medium")), None)
    if low is not None:
        n.incident(low, is_new=True)
        assert len(smtp_server.messages) == before


def test_email_rate_limit_digests_instead_of_dropping(sim_ctx, smtp_server):
    sim_ctx.settings.notify.rate_limit_per_10min = 2
    try:
        n = _notifier(sim_ctx, smtp_server, email={"recipients": ["soc@corp.test"], "min_severity": "low"})
        incs = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"]
        start = len(smtp_server.messages)
        for inc in incs[:6]:
            n.incident(inc, is_new=True)
        assert len(smtp_server.messages) - start == 2
        assert n.flush_digests() == 1
        _, raw = smtp_server.messages[-1]
        assert "[ALA digest] 4 alerts" in _mail(raw)["Subject"]
        statuses = [r["status"] for r in sim_ctx.store.list_notifications("default")]
        assert "digested" in statuses and "sent" in statuses
    finally:
        sim_ctx.settings.notify.rate_limit_per_10min = 20


def test_breach_notice_is_urgent_and_lists_deadlines(sim_ctx, smtp_server):
    from ala.compliance import breach as breach_mod
    _notifier(sim_ctx, smtp_server, email={"recipients": ["soc@corp.test"]}, breach_recipients=["dpo@corp.test"])
    sim_ctx.notifier = _notifier(sim_ctx, smtp_server, email={"recipients": ["soc@corp.test"]},
                                 breach_recipients=["dpo@corp.test"])
    sim_ctx.notifier.limiter = type("L", (), {"allow": staticmethod(lambda *a, **k: False)})()  # exhausted
    inc = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"][0]
    breach_mod.declare(sim_ctx, "default", inc.id, "ana", frameworks=["cert_in_2022", "dpdp_2023"])
    rcpts, raw = smtp_server.messages[-1]
    assert rcpts == ["dpo@corp.test"]
    body = _mail(raw).get_payload(0).get_payload(decode=True).decode()
    assert "CERT-In" in body and "Data Protection Board" in body


def test_chat_channels_and_ssrf_guard():
    seen = []
    t = httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(200))[1])
    SlackChannel(f"{PUBLIC}/hooks/x", transport=t).send("Title <b>", "a < b & c", "https://ala.local/#/x")
    payload = json.loads(seen[-1].content)
    assert "&lt;" in payload["blocks"][1]["text"]["text"] and "&amp;" in payload["blocks"][1]["text"]["text"]
    TeamsChannel(f"{PUBLIC}/teams", transport=t).send("T", "x", "https://ala.local")
    card = json.loads(seen[-1].content)["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard"
    for bad in ("http://203.0.113.10/x", "https://10.0.0.8/hook", "https://169.254.169.254/latest"):
        with pytest.raises(UnsafeURL):
            SlackChannel(bad, transport=t)
    assert SlackChannel("https://10.0.0.8/hook", transport=t, allow_private=True)


def test_webhook_signature():
    seen = []
    t = httpx.MockTransport(lambda r: (seen.append(r), httpx.Response(204))[1])
    WebhookChannel(f"{PUBLIC}/hook", "s3cret-key", transport=t).send_json({"id": "inc-1"})
    r = seen[-1]
    ts, sig = r.headers["X-ALA-Timestamp"], r.headers["X-ALA-Signature"]
    expected = hmac.new(b"s3cret-key", ts.encode() + b"." + r.content, hashlib.sha256).hexdigest()
    assert sig == "sha256=" + expected


# ------------------------------------------------------------- write-back
def _alert_docs(ctx):
    inc = [i for i in ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"][0]
    det = ctx.store.get_detections("default", inc.detection_ids[:1])[0]
    return [sign_alert(incident_alert(inc, ctx.attack), ctx.keys), sign_alert(detection_alert(det, ctx.attack), ctx.keys)]


def test_alert_documents_are_ecs_and_signed(sim_ctx):
    inc_doc, det_doc = _alert_docs(sim_ctx)
    for d in (inc_doc, det_doc):
        assert d["event"]["kind"] == "alert" and d["threat"]["framework"] == "MITRE ATT&CK"
        assert d["ala"]["tenant"] == "default" and verify_alert(d, sim_ctx.keys)
        assert d["threat"]["technique"]["id"]


def test_splunk_hec_and_bulk_writers(sim_ctx):
    docs = _alert_docs(sim_ctx)
    seen = []

    def handler(r):
        seen.append(r)
        if r.url.path.endswith("/_bulk"):
            return httpx.Response(200, json={"errors": False, "items": []})
        return httpx.Response(200, json={"code": 0})
    t = httpx.MockTransport(handler)
    SplunkHECWriter("splunk", "https://splunk.test:8088", "tok", transport=t).write(docs)
    r = seen[-1]
    assert r.headers["Authorization"] == "Splunk tok" and r.url.path == "/services/collector/event"
    lines = [json.loads(x) for x in r.content.decode().splitlines()]
    assert all(x["sourcetype"] == "ala:alert" and x["index"] == "ala" for x in lines)
    BulkWriter("elastic", "https://es.test:9200", api_key="k", transport=t).write(docs)
    r = seen[-1]
    body = r.content.decode().splitlines()
    created = docs[0]["event"]["created"]
    assert json.loads(body[0])["index"]["_index"] == f"ala-alerts-default-{created[:4]}.{created[5:7]}"
    from ala.output.writers import doc_id
    assert json.loads(body[0])["index"]["_id"] == doc_id(docs[0])  # stable id: re-sends overwrite, never duplicate
    bad = httpx.MockTransport(lambda r: httpx.Response(200, json={"errors": True, "items": [
        {"index": {"status": 400, "error": "mapping"}}]}))
    with pytest.raises(WriteError):
        BulkWriter("elastic", "https://es.test:9200", transport=bad).write(docs)


def test_wazuh_syslog_format_and_udp_delivery(sim_ctx):
    docs = _alert_docs(sim_ctx)
    line = WazuhSyslogWriter.format(docs[0]).decode()
    assert line.startswith("<108>1 ") and "[ala@32473 id=" in line and " ala_alert: {" in line
    assert "\n" not in line
    compact = json.loads(line.split(" ala_alert: ", 1)[1])
    assert compact["tenant"] == "default" and compact["techniques"]
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(3)
    WazuhSyslogWriter("wazuh", "127.0.0.1", rx.getsockname()[1]).write(docs[:1])
    data, _ = rx.recvfrom(9000)
    assert data.startswith(b"<108>1 ")
    rx.close()


def test_writer_pool_spools_failures_and_replays(tmp_path, sim_ctx):
    docs = _alert_docs(sim_ctx)

    class Flaky:
        name = "flaky"

        def __init__(self):
            self.up, self.got = False, []

        def write(self, batch):
            if not self.up:
                raise WriteError("down")
            self.got.extend(batch)
    w = Flaky()
    pool = WriterPool([w], tmp_path / "spool", max_attempts=2, backoff=0.01, synchronous=True)
    pool.submit(docs)
    assert pool.stats["flaky"]["spooled"] == 2 and not w.got
    w.up = True
    assert pool.replay_spool() == 2 and len(w.got) == 2
    assert not list((tmp_path / "spool").glob("*.ndjson")) or not (tmp_path / "spool" / "flaky.ndjson").read_text()
    fw = FileWriter("file", tmp_path / "out" / "alerts.ndjson")
    fw.write(docs)
    assert len((tmp_path / "out" / "alerts.ndjson").read_text().splitlines()) == 2


def test_wazuh_tcp_syslog_is_newline_framed(sim_ctx):
    """Wazuh remoted splits TCP syslog on newlines; each alert must arrive as exactly one line."""
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = []

    def accept():
        conn, _ = srv.accept()
        with conn:
            buf = b""
            while chunk := conn.recv(65536):
                buf += chunk
            got.append(buf)
    th = threading.Thread(target=accept)
    th.start()
    docs = _alert_docs(sim_ctx) + _alert_docs(sim_ctx)[:1]
    WazuhSyslogWriter("wazuh", "127.0.0.1", srv.getsockname()[1], "tcp").write(docs)
    th.join(5)
    srv.close()
    lines = got[0].split(b"\n")
    assert lines[-1] == b"" and len(lines) == 4
    assert all(line.startswith(b"<108>1 ") and b" ala_alert: {" in line for line in lines[:3])


def test_maintenance_replays_spool_after_outage_without_losing_alerts(tmp_path, sim_ctx):
    """Alerts spooled during a SIEM outage are delivered by the periodic job, including the leftovers
    of a replay that was interrupted by a crash; a torn line is set aside instead of blocking the rest."""
    from types import SimpleNamespace

    from ala.pipeline.maintenance import Maintenance
    from ala.util.jsonutil import dumps
    docs = _alert_docs(sim_ctx)

    class Sink:
        name = "siem"

        def __init__(self):
            self.up, self.got = False, []

        def write(self, batch):
            if not self.up:
                raise WriteError("down")
            self.got.extend(batch)
    w = Sink()
    spool = tmp_path / "spool"
    pool = WriterPool([w], spool, max_attempts=1, backoff=0.0, synchronous=True)
    (spool / "siem.replaying").write_text(dumps(docs[0]) + "\n{torn wri\n", encoding="utf-8")   # crashed replay
    pool.submit(docs[1:])                                                                       # outage
    assert (spool / "siem.ndjson").exists() and not w.got
    flushed: list[int] = []
    m = Maintenance(SimpleNamespace(writer_pool=pool, notifier=SimpleNamespace(flush_digests=lambda: flushed.append(1) or 0)),
                    cluster_jobs=False, digest_seconds=0)
    assert m.tick()["spool"] == 0 and not w.got           # still down: everything stays spooled
    respooled = [ln for ln in (spool / "siem.ndjson").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(respooled) == len(docs) and not (spool / "siem.replaying").exists()
    w.up = True
    m._last["spool"] -= 3600
    assert m.tick()["spool"] == len(docs)
    assert sorted(dumps(d) for d in w.got) == sorted(dumps(d) for d in docs)
    assert (spool / "siem.corrupt").read_text(encoding="utf-8").strip() == "{torn wri"
    assert flushed                                          # e-mail digests are flushed by the same job runner
