"""Delivery channels. Every channel escapes alert text for its own format (HTML, Slack mrkdwn,
Adaptive Cards, ticket bodies) because alert text can contain attacker-controlled log content."""
from __future__ import annotations

import hashlib
import hmac
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Any

import httpx

from ..security.netguard import pinned_transport, validate_outbound_url
from ..security.sanitize import header_name, header_value
from ..util.text import scrub_surrogates
from ..util.jsonutil import dumps


class ChannelError(RuntimeError):
    pass


class EmailChannel:
    name = "email"

    def __init__(self, host: str, port: int = 587, *, starttls: bool = True, use_ssl: bool = False,
                 username: str | None = None, password: str | None = None, sender: str = "ala@localhost",
                 timeout: float = 15.0, verify_tls: bool = True) -> None:
        self.host, self.port = host, port
        self.starttls, self.use_ssl = starttls, use_ssl
        self.username, self.password = username, password
        self.sender = sender
        self.timeout = timeout
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.ssl_context = ctx

    def build(self, to: list[str], subject: str, text: str, html: str | None = None,
              headers: dict[str, str] | None = None) -> EmailMessage:
        msg = EmailMessage()
        msg["From"] = header_value(self.sender)
        msg["To"] = ", ".join(header_value(t) for t in to)
        msg["Subject"] = header_value(subject, 200)
        msg["Date"] = formatdate(localtime=False)
        msg["Message-ID"] = make_msgid(domain="ala.local")
        for k, v in (headers or {}).items():
            msg[header_name(k)] = header_value(v)
        msg.set_content(scrub_surrogates(text))
        if html:
            msg.add_alternative(scrub_surrogates(html), subtype="html")
        return msg

    def send(self, to: list[str], subject: str, text: str, html: str | None = None,
             headers: dict[str, str] | None = None) -> None:
        if not to:
            return
        msg = self.build(to, subject, text, html, headers)
        try:
            if self.use_ssl:
                with smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=self.ssl_context) as s:
                    self._login_send(s, msg)
            else:
                with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as s:
                    s.ehlo()
                    if self.starttls:
                        s.starttls(context=self.ssl_context)
                        s.ehlo()
                    self._login_send(s, msg)
        except (smtplib.SMTPException, OSError) as exc:
            raise ChannelError(f"SMTP delivery failed: {exc}") from exc

    def _login_send(self, s: smtplib.SMTP, msg: EmailMessage) -> None:
        if self.username and self.password:
            s.login(self.username, self.password)
        s.send_message(msg)


class _HTTPChannel:
    def __init__(self, url: str, *, allow_private: bool = False, transport: httpx.BaseTransport | None = None,
                 headers: dict[str, str] | None = None, timeout: float = 10.0) -> None:
        # always checked, also when a custom transport (proxy, tests) is used: tenant admins set these URLs
        validate_outbound_url(url, allow_private=allow_private)
        self.url = url
        kw: dict[str, Any] = {"timeout": timeout, "headers": headers or {},
                              "transport": transport or pinned_transport(allow_private=allow_private)}
        self.client = httpx.Client(**kw)

    def _post(self, payload: Any, url: str | None = None, headers: dict[str, str] | None = None) -> httpx.Response:
        try:
            r = self.client.post(url or self.url, content=dumps(payload).encode(),
                                 headers={"Content-Type": "application/json", **(headers or {})})
        except httpx.HTTPError as exc:
            raise ChannelError(str(exc)) from exc
        if r.status_code >= 300:
            raise ChannelError(f"HTTP {r.status_code}: {r.text[:200]}")
        return r


def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackChannel(_HTTPChannel):
    name = "slack"

    def send(self, title: str, text: str, link: str | None = None) -> None:
        body = _slack_escape(text)[:2900]
        blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                  {"type": "section", "text": {"type": "mrkdwn", "text": body}}]
        if link:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"<{link}|Open in ALA>"}})
        self._post({"text": title[:150], "blocks": blocks})


class TeamsChannel(_HTTPChannel):
    """Microsoft Teams via a Workflows (Power Automate) webhook posting an Adaptive Card."""
    name = "teams"

    def send(self, title: str, text: str, link: str | None = None) -> None:
        card: dict[str, Any] = {"type": "AdaptiveCard", "version": "1.4", "body": [
            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": title[:150], "wrap": True},
            {"type": "TextBlock", "text": text[:2900], "wrap": True}]}
        if link:
            card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in ALA", "url": link}]
        self._post({"type": "message", "attachments": [
            {"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]})


class WebhookChannel(_HTTPChannel):
    name = "webhook"

    def __init__(self, url: str, secret: str | None = None, **kw: Any) -> None:
        super().__init__(url, **kw)
        self.secret = secret.encode() if secret else None

    def send_json(self, payload: dict[str, Any]) -> None:
        body = dumps(payload).encode()
        headers = {}
        if self.secret:
            ts = str(int(time.time()))
            headers = {"X-ALA-Timestamp": ts,
                       "X-ALA-Signature": "sha256=" + hmac.new(self.secret, ts.encode() + b"." + body,
                                                               hashlib.sha256).hexdigest()}
        try:
            r = self.client.post(self.url, content=body, headers={"Content-Type": "application/json", **headers})
        except httpx.HTTPError as exc:
            raise ChannelError(str(exc)) from exc
        if r.status_code >= 300:
            raise ChannelError(f"HTTP {r.status_code}")


class JiraChannel(_HTTPChannel):
    name = "jira"

    def __init__(self, base_url: str, email: str, api_token: str, project_key: str, issue_type: str = "Task",
                 **kw: Any) -> None:
        import base64
        auth = base64.b64encode(f"{email}:{api_token}".encode()).decode()
        super().__init__(base_url.rstrip("/"), headers={"Authorization": f"Basic {auth}"}, **kw)
        self.project_key, self.issue_type = project_key, issue_type

    def create(self, title: str, text: str, labels: list[str]) -> str:
        doc = {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line[:2000]}]}
            for line in text.splitlines() if line.strip()][:50]}
        r = self._post({"fields": {"project": {"key": self.project_key}, "issuetype": {"name": self.issue_type},
                                   "summary": title[:250], "description": doc,
                                   "labels": [l.replace(" ", "-")[:50] for l in labels]}},
                       url=f"{self.url}/rest/api/3/issue")
        return r.json().get("key", "")


class ServiceNowChannel(_HTTPChannel):
    name = "servicenow"

    def __init__(self, instance_url: str, username: str, password: str, **kw: Any) -> None:
        import base64
        auth = base64.b64encode(f"{username}:{password}".encode()).decode()
        super().__init__(instance_url.rstrip("/"), headers={"Authorization": f"Basic {auth}",
                                                            "Accept": "application/json"}, **kw)

    def create(self, title: str, text: str, urgency: int) -> str:
        r = self._post({"short_description": title[:160], "description": text[:4000], "urgency": str(urgency),
                        "impact": str(urgency), "category": "security"}, url=f"{self.url}/api/now/table/incident")
        return (r.json().get("result") or {}).get("number", "")
