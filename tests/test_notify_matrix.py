"""Breadth tests for the notifications component: delivery channels (Slack, Teams, webhook) and the
signed-alert envelope. Covers per-format escaping, truncation, link placement, webhook HMAC, SSRF
refusal across every channel, and alert signature tamper-evidence. Complements test_notify_outputs.py
(e-mail, rate-limit digests, SIEM write-back writers, spooling)."""
from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest

from ala.notify.channels import ChannelError, SlackChannel, TeamsChannel, WebhookChannel
from ala.output.alerts import detection_alert, incident_alert, sign_alert, verify_alert
from ala.security.netguard import UnsafeURL

PUBLIC = "https://203.0.113.10"      # documentation range: structurally public, never resolved
CHANNELS = {"slack": SlackChannel, "teams": TeamsChannel, "webhook": WebhookChannel}


def capturing(status: int = 200):
    box: dict = {}

    def handler(req: httpx.Request) -> httpx.Response:
        box["req"] = req
        box["content"] = req.content
        try:
            box["json"] = json.loads(req.content)
        except ValueError:
            box["json"] = None
        return httpx.Response(status)
    return httpx.MockTransport(handler), box


# --------------------------------------------------------------------------- Slack
PAYLOADS = ["<b>x</b>", "a & b", "<script>alert(1)</script>", "<@U123> ping", ">quote", "mix <>&", "plain text"]


@pytest.mark.parametrize("text", PAYLOADS)
def test_slack_escapes_mrkdwn(text):
    tr, box = capturing()
    SlackChannel(PUBLIC, transport=tr).send("Title", text, None)
    body = box["json"]["blocks"][1]["text"]["text"]
    assert "<" not in body and ">" not in body
    if "&" in text:
        assert "&amp;" in body


def test_slack_truncates_title_and_body():
    tr, box = capturing()
    SlackChannel(PUBLIC, transport=tr).send("T" * 400, "B" * 5000)
    assert len(box["json"]["blocks"][0]["text"]["text"]) <= 150
    assert len(box["json"]["blocks"][1]["text"]["text"]) <= 2900


def test_slack_link_section():
    tr, box = capturing()
    SlackChannel(PUBLIC, transport=tr).send("T", "body", "https://ala.example/incident/1")
    assert any("Open in ALA" in b.get("text", {}).get("text", "") for b in box["json"]["blocks"])


def test_slack_header_carries_title():
    tr, box = capturing()
    SlackChannel(PUBLIC, transport=tr).send("Breach detected", "body")
    assert box["json"]["blocks"][0]["text"]["text"] == "Breach detected"


@pytest.mark.parametrize("status", [400, 403, 500, 503])
def test_slack_http_error_raises(status):
    tr, _ = capturing(status)
    with pytest.raises(ChannelError):
        SlackChannel(PUBLIC, transport=tr).send("T", "b")


def test_slack_transport_error_raises():
    def boom(req):
        raise httpx.ConnectError("refused")
    with pytest.raises(ChannelError):
        SlackChannel(PUBLIC, transport=httpx.MockTransport(boom)).send("T", "b")


# --------------------------------------------------------------------------- Teams
def test_teams_posts_adaptive_card():
    tr, box = capturing()
    TeamsChannel(PUBLIC, transport=tr).send("Title", "text body")
    att = box["json"]["attachments"][0]
    assert att["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert att["content"]["type"] == "AdaptiveCard"


def test_teams_truncates():
    tr, box = capturing()
    TeamsChannel(PUBLIC, transport=tr).send("T" * 400, "B" * 5000)
    blocks = box["json"]["attachments"][0]["content"]["body"]
    assert len(blocks[0]["text"]) <= 150 and len(blocks[1]["text"]) <= 2900


def test_teams_link_becomes_action():
    tr, box = capturing()
    TeamsChannel(PUBLIC, transport=tr).send("T", "b", "https://ala.example/i/1")
    actions = box["json"]["attachments"][0]["content"]["actions"]
    assert actions[0]["type"] == "Action.OpenUrl" and actions[0]["url"].startswith("https://")


@pytest.mark.parametrize("text", PAYLOADS)
def test_teams_carries_text_as_structured_json(text):
    """Teams text rides inside JSON (not interpolated into HTML), so the exact bytes survive."""
    tr, box = capturing()
    TeamsChannel(PUBLIC, transport=tr).send("T", text)
    assert box["json"]["attachments"][0]["content"]["body"][1]["text"] == text[:2900]


# --------------------------------------------------------------------------- Webhook
def test_webhook_roundtrips_payload():
    tr, box = capturing()
    WebhookChannel(PUBLIC, transport=tr).send_json({"alert": True, "n": 5, "txt": "<x>&"})
    assert box["json"] == {"alert": True, "n": 5, "txt": "<x>&"}


def test_webhook_hmac_present_and_correct():
    tr, box = capturing()
    WebhookChannel(PUBLIC, secret="s3cret", transport=tr).send_json({"a": 1})
    req = box["req"]
    ts = req.headers["X-ALA-Timestamp"]
    expected = "sha256=" + hmac.new(b"s3cret", ts.encode() + b"." + box["content"], hashlib.sha256).hexdigest()
    assert req.headers["X-ALA-Signature"] == expected


def test_webhook_no_signature_without_secret():
    tr, box = capturing()
    WebhookChannel(PUBLIC, transport=tr).send_json({"a": 1})
    assert "X-ALA-Signature" not in box["req"].headers


@pytest.mark.parametrize("status", [401, 404, 500])
def test_webhook_http_error_raises(status):
    tr, _ = capturing(status)
    with pytest.raises(ChannelError):
        WebhookChannel(PUBLIC, transport=tr).send_json({"a": 1})


@pytest.mark.parametrize("payload", [
    {"unicode": "café ☕ \u00e9"}, {"nested": {"deep": [1, 2, {"x": None}]}}, {"empty": ""}, {"big": "z" * 10000},
])
def test_webhook_payload_shapes(payload):
    tr, box = capturing()
    WebhookChannel(PUBLIC, transport=tr).send_json(payload)
    assert box["json"] == payload


# --------------------------------------------------------------------------- SSRF refusal (every channel)
UNSAFE_URLS = [
    "http://203.0.113.10",            # http scheme (https required)
    "https://127.0.0.1",
    "https://10.0.0.5",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]",
    "ftp://example.com",
    "https://192.168.1.1",
    "https://localhost",
    "https://0.0.0.0",
]


@pytest.mark.parametrize("name,cls", sorted(CHANNELS.items()))
@pytest.mark.parametrize("url", UNSAFE_URLS)
def test_channel_refuses_unsafe_url(name, cls, url):
    with pytest.raises((UnsafeURL, ValueError)):
        cls(url)


@pytest.mark.parametrize("name,cls", sorted(CHANNELS.items()))
def test_channel_accepts_public_url(name, cls):
    tr, _ = capturing()
    cls(PUBLIC, transport=tr)          # must not raise


# --------------------------------------------------------------------------- alert envelope structure
@pytest.fixture(scope="module")
def one_detection(sim_ctx):
    dets = sim_ctx.store.list_detections("default", limit=50)
    assert dets, "the simulated tenant should have detections"
    return next((d for d in dets if d.techniques), dets[0])


@pytest.fixture(scope="module")
def one_incident(sim_ctx):
    incs = [i for i in sim_ctx.store.list_incidents("default", status=None, limit=500) if i.status != "merged"]
    assert incs
    return incs[0]


def test_detection_alert_shape(sim_ctx, one_detection):
    doc = detection_alert(one_detection, sim_ctx.attack)
    assert doc["event"]["kind"] == "alert" and doc["ala"]["type"] == "detection"
    assert doc["ala"]["tenant"] == "default" and "threat" in doc and doc["ala"]["alert"] is True


def test_incident_alert_shape(sim_ctx, one_incident):
    doc = incident_alert(one_incident, sim_ctx.attack)
    assert doc["event"]["kind"] == "alert" and doc["ala"]["type"] == "incident"
    assert doc["rule"]["id"] == "ala-incident" and doc["ala"]["tenant"] == "default"


# --------------------------------------------------------------------------- alert signing / tamper
def test_detection_alert_sign_roundtrip(sim_ctx, one_detection):
    doc = sign_alert(detection_alert(one_detection, sim_ctx.attack), sim_ctx.keys)
    assert verify_alert(doc, sim_ctx.keys)


def test_incident_alert_sign_roundtrip(sim_ctx, one_incident):
    doc = sign_alert(incident_alert(one_incident, sim_ctx.attack), sim_ctx.keys)
    assert verify_alert(doc, sim_ctx.keys)


def _tamper(doc, path, value):
    cur = doc
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = value
    return doc


TAMPERS = [
    (["message"], "benign"),
    (["event", "severity"], 1),
    (["rule", "name"], "renamed"),
    (["ala", "score"], 1),
    (["ala", "severity"], "low"),
    (["ala", "status"], "closed"),
    (["@timestamp"], "1999-01-01T00:00:00Z"),
]


@pytest.mark.parametrize("path,value", TAMPERS, ids=[":".join(p) for p, _ in TAMPERS])
def test_detection_alert_tamper_detected(sim_ctx, one_detection, path, value):
    doc = sign_alert(detection_alert(one_detection, sim_ctx.attack), sim_ctx.keys)
    _tamper(doc, path, value)
    assert not verify_alert(doc, sim_ctx.keys)


@pytest.mark.parametrize("path,value", TAMPERS, ids=[":".join(p) for p, _ in TAMPERS])
def test_incident_alert_tamper_detected(sim_ctx, one_incident, path, value):
    doc = sign_alert(incident_alert(one_incident, sim_ctx.attack), sim_ctx.keys)
    _tamper(doc, path, value)
    assert not verify_alert(doc, sim_ctx.keys)


def test_alert_added_field_detected(sim_ctx, one_incident):
    doc = sign_alert(incident_alert(one_incident, sim_ctx.attack), sim_ctx.keys)
    doc["ala"]["injected"] = "payload"
    assert not verify_alert(doc, sim_ctx.keys)


def test_alert_tenant_swap_detected(sim_ctx, one_incident):
    doc = sign_alert(incident_alert(one_incident, sim_ctx.attack), sim_ctx.keys)
    doc["ala"]["tenant"] = "acme"
    try:
        assert not verify_alert(doc, sim_ctx.keys)
    except (KeyError, ValueError):
        pass                            # a different tenant's key is unavailable: also a rejection


# --------------------------------------------------------------------------- delivery mechanics
@pytest.mark.parametrize("name,cls", sorted(CHANNELS.items()))
def test_channel_posts_once_to_configured_url(name, cls):
    tr, box = capturing()
    ch = cls(PUBLIC, transport=tr)
    (ch.send_json({"a": 1}) if name == "webhook" else ch.send("T", "body"))
    assert str(box["req"].url) == PUBLIC and box["req"].method == "POST"


@pytest.mark.parametrize("name,cls", sorted(CHANNELS.items()))
def test_channel_sets_json_content_type(name, cls):
    tr, box = capturing()
    ch = cls(PUBLIC, transport=tr)
    (ch.send_json({"a": 1}) if name == "webhook" else ch.send("T", "body"))
    assert box["req"].headers["Content-Type"].startswith("application/json")


def test_webhook_timestamp_is_unix_seconds():
    import time
    tr, box = capturing()
    WebhookChannel(PUBLIC, secret="k", transport=tr).send_json({"a": 1})
    ts = int(box["req"].headers["X-ALA-Timestamp"])
    assert abs(ts - int(time.time())) < 120


def test_detection_alert_carries_attack_release(sim_ctx, one_detection):
    assert detection_alert(one_detection, sim_ctx.attack)["ala"]["attack_release"]


def test_incident_alert_carries_attack_release(sim_ctx, one_incident):
    assert incident_alert(one_incident, sim_ctx.attack)["ala"]["attack_release"]


def test_detection_alert_entities_capped(sim_ctx, one_detection):
    doc = detection_alert(one_detection, sim_ctx.attack)
    assert len(doc["related"]["ip"]) <= 20 and len(doc["related"]["user"]) <= 20


def test_incident_alert_message_falls_back_to_title(sim_ctx, one_incident):
    doc = incident_alert(one_incident, sim_ctx.attack)
    assert doc["message"]                         # summary or title, never empty


@pytest.mark.parametrize("secret", [None, "short", "a-much-longer-shared-secret-value"])
def test_webhook_signature_presence_tracks_secret(secret):
    tr, box = capturing()
    WebhookChannel(PUBLIC, secret=secret, transport=tr).send_json({"n": 1})
    assert ("X-ALA-Signature" in box["req"].headers) == (secret is not None)
