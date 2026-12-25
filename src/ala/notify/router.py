"""Routes incident and breach notifications per tenant, with rate limiting and digests.

Tenant settings (``tenants.settings["notify"]``)::

    {"email": {"recipients": ["soc@corp.com"], "min_severity": "high"},
     "breach_recipients": ["ciso@corp.com", "dpo@corp.com"],
     "slack_webhook": "env:SLACK_URL", "teams_webhook": "env:TEAMS_URL",
     "webhook": {"url": "https://...", "secret": "env:HOOK_SECRET"},
     "jira": {"url": "...", "email": "...", "token": "env:JIRA", "project": "SEC", "min_severity": "critical"},
     "servicenow": {"url": "...", "username": "...", "password": "env:SNOW"}}
"""
from __future__ import annotations

import logging
import threading
from typing import Any

from ..explain.builder import credits
from ..security.ratelimit import RateLimiter
from ..security.sanitize import html as esc
from ..util.timeutil import to_iso, utcnow
from .channels import (ChannelError, EmailChannel, JiraChannel, ServiceNowChannel, SlackChannel, TeamsChannel,
                       WebhookChannel)

log = logging.getLogger("ala.notify")
_SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class Notifier:
    def __init__(self, ctx: Any, *, email: EmailChannel | None = None, transport=None) -> None:  # noqa: ANN001
        self.ctx = ctx
        self.transport = transport
        self._http = {"transport": transport, "allow_private": ctx.settings.security.allow_private_webhooks}
        cfg = ctx.settings.notify
        self.base_url = cfg.public_base_url.rstrip("/")
        self.email = email
        if self.email is None and cfg.smtp is not None:
            s = cfg.smtp
            self.email = EmailChannel(s.host, s.port, starttls=s.starttls, use_ssl=s.ssl,
                                      username=ctx.resolve_secret(s.username) if s.username else None,
                                      password=ctx.resolve_secret(s.password) if s.password else None,
                                      sender=s.sender, timeout=s.timeout_seconds, verify_tls=s.verify_tls)
        self.limiter = RateLimiter(cfg.rate_limit_per_10min / 10.0, burst=cfg.rate_limit_per_10min)
        self.default_min = cfg.email_min_severity
        self._digest: dict[tuple[str, str], list[str]] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- helpers
    def _settings(self, tenant: str) -> dict[str, Any]:
        return (self.ctx.tenant_settings(tenant) or {}).get("notify", {})

    def _record(self, tenant: str, channel: str, target: str, subject: str, status: str, ref: tuple[str, str],
                error: str | None = None) -> None:
        self.ctx.store.add_notification({"tenant_id": tenant, "channel": channel, "target": target[:300],
                                         "subject": subject[:300], "status": status,
                                         "sent_at": to_iso(utcnow()) if status == "sent" else None,
                                         "error": error, "ref_type": ref[0], "ref_id": ref[1]})

    def _link(self, kind: str, ident: str) -> str:
        return f"{self.base_url}/#/{kind}/{ident}"

    # -------------------------------------------------------------- incidents
    def incident(self, inc: Any, is_new: bool) -> None:
        tenant = inc.tenant
        st = self._settings(tenant)
        email_cfg = st.get("email", {})
        min_sev = email_cfg.get("min_severity", self.default_min)
        if _SEV.get(inc.severity, 0) < _SEV.get(min_sev, 2):
            return
        subject = f"[ALA {inc.severity.upper()}] {inc.title}"
        text, html_body = self.render_incident(inc)
        link = self._link("incidents", inc.id)
        for to in email_cfg.get("recipients", []):
            self._send_email(tenant, to, subject, text, html_body, ("incident", inc.id))
        self._chat(tenant, st, subject, f"{inc.summary}\nScore {inc.score}. Techniques: "
                   f"{', '.join(inc.techniques[:8])}", link, ("incident", inc.id))
        hook = st.get("webhook")
        if hook and hook.get("url"):
            self._try(tenant, "webhook", hook["url"], subject, ("incident", inc.id), lambda: WebhookChannel(
                hook["url"], self.ctx.resolve_secret(hook.get("secret")) if hook.get("secret") else None,
                **self._http).send_json({"type": "incident", "id": inc.id, "severity": inc.severity,
                                                     "score": inc.score, "title": inc.title, "summary": inc.summary,
                                                     "techniques": inc.techniques, "link": link}))
        jira = st.get("jira")
        if jira and is_new and _SEV.get(inc.severity, 0) >= _SEV.get(jira.get("min_severity", "critical"), 3):
            self._try(tenant, "jira", jira["url"], subject, ("incident", inc.id), lambda: JiraChannel(
                jira["url"], jira["email"], self.ctx.resolve_secret(jira["token"]), jira["project"],
                **self._http).create(subject, text, ["ala", inc.severity] + inc.techniques[:5]))
        snow = st.get("servicenow")
        if snow and is_new and _SEV.get(inc.severity, 0) >= _SEV.get(snow.get("min_severity", "critical"), 3):
            self._try(tenant, "servicenow", snow["url"], subject, ("incident", inc.id), lambda: ServiceNowChannel(
                snow["url"], snow["username"], self.ctx.resolve_secret(snow["password"]),
                **self._http).create(subject, text, 1 if inc.severity == "critical" else 2))

    def _chat(self, tenant: str, st: dict, title: str, text: str, link: str, ref: tuple[str, str]) -> None:
        for key, cls in (("slack_webhook", SlackChannel), ("teams_webhook", TeamsChannel)):
            ref_url = st.get(key)
            if ref_url:
                url = self.ctx.resolve_secret(ref_url) if ":" in ref_url and not ref_url.startswith("http") else ref_url
                self._try(tenant, key.split("_")[0], url, title, ref,
                          lambda u=url, c=cls: c(u, **self._http).send(title, text, link))

    def _try(self, tenant: str, channel: str, target: str, subject: str, ref: tuple[str, str], fn) -> None:  # noqa: ANN001
        try:
            fn()
            self._record(tenant, channel, target, subject, "sent", ref)
        except (ChannelError, Exception) as exc:  # noqa: BLE001 - never break detection on delivery errors
            log.warning("%s notification failed: %s", channel, exc)
            self._record(tenant, channel, target, subject, "failed", ref, str(exc)[:300])

    def _send_email(self, tenant: str, to: str, subject: str, text: str, html_body: str, ref: tuple[str, str],
                    urgent: bool = False) -> None:
        if self.email is None:
            self._record(tenant, "email", to, subject, "skipped", ref, "SMTP not configured")
            return
        if not urgent and not self.limiter.allow(f"{tenant}:{to}"):
            with self._lock:
                self._digest.setdefault((tenant, to), []).append(subject)
            self._record(tenant, "email", to, subject, "digested", ref)
            return
        self._try(tenant, "email", to, subject, ref, lambda: self.email.send([to], subject, text, html_body))

    def flush_digests(self) -> int:
        with self._lock:
            pending, self._digest = self._digest, {}
        sent = 0
        for (tenant, to), subjects in pending.items():
            text = "ALA held these alerts to avoid flooding your inbox:\n\n" + "\n".join(f"- {s}" for s in subjects)
            html_body = "<p>ALA held these alerts to avoid flooding your inbox:</p><ul>" + "".join(
                f"<li>{esc(s)}</li>" for s in subjects) + "</ul>"
            title = f"[ALA digest] {len(subjects)} alert{'s' if len(subjects) != 1 else ''}"
            if self.email:
                self._try(tenant, "email", to, title, ("digest", ""), lambda: self.email.send([to], title, text, html_body))
                sent += 1
        return sent

    def render_incident(self, inc: Any) -> tuple[str, str]:
        dets = self.ctx.store.get_detections(inc.tenant, inc.detection_ids[:10])
        link = self._link("incidents", inc.id)
        stages = " -> ".join(s["name"] for s in inc.stage_order)
        lines = [inc.title, "", inc.summary, "", f"Score: {inc.score} ({inc.severity})", f"Stages: {stages}",
                 f"Techniques: {', '.join(inc.techniques)}", "", "Detections:"]
        for d in dets:
            lines.append(f"- [{d.severity}] {d.title} ({d.entity_type}: {d.entity_value})")
            lines.append(f"  Why: {(d.explanation or {}).get('summary', '')}")
        authors = list(dict.fromkeys(line for d in dets for line in credits(d.explanation)))
        if authors:
            lines += ["", "Community rules that matched:", *(f"- {a}" for a in authors)]
        lines += ["", f"Open in ALA: {link}", "This e-mail contains log data; treat it as confidential."]
        rows = "".join(f"<tr><td>{esc(d.severity)}</td><td>{esc(d.title)}</td><td>{esc(d.entity_type)}: "
                       f"{esc(d.entity_value)}</td><td>{esc((d.explanation or {}).get('summary', ''))}</td></tr>"
                       for d in dets)
        html_body = (f"<h2>{esc(inc.title)}</h2><p>{esc(inc.summary)}</p>"
                     f"<p><b>Score:</b> {inc.score} ({esc(inc.severity)})<br><b>Stages:</b> {esc(stages)}<br>"
                     f"<b>Techniques:</b> {esc(', '.join(inc.techniques))}</p>"
                     f"<table border='1' cellpadding='4' cellspacing='0'><tr><th>Severity</th><th>Detection</th>"
                     f"<th>Entity</th><th>Why</th></tr>{rows}</table>"
                     f"<p><a href='{esc(link)}'>Open in ALA</a></p>"
                     + "".join(f"<p style='color:#666'>{esc(a)}</p>" for a in authors) +
                     "<p style='color:#666'>This e-mail contains log data; treat it as confidential.</p>")
        return "\n".join(lines), html_body

    # ----------------------------------------------------------------- breach
    def breach(self, tenant: str, breach: dict[str, Any], inc: Any) -> None:
        st = self._settings(tenant)
        recipients = st.get("breach_recipients") or st.get("email", {}).get("recipients", [])
        doc = breach["doc"]
        subject = f"[ALA BREACH DECLARED] {inc.title}"
        lines = [f"A personal-data / security breach was declared for incident {inc.id} by {breach['declared_by']}.",
                 "", "Regulatory deadlines:"]
        for t in doc["tasks"]:
            lines.append(f"- {t['framework_name']}: {t['action']} by {t['due_at']} ({t['authority']})")
        lines += ["", inc.summary, "", f"Open in ALA: {self._link('incidents', inc.id)}"]
        rows = "".join(f"<tr><td>{esc(t['framework_name'])}</td><td>{esc(t['action'])}</td><td>{esc(t['authority'])}"
                       f"</td><td><b>{esc(t['due_at'])}</b></td></tr>" for t in doc["tasks"])
        html_body = (f"<h2>Breach declared: {esc(inc.title)}</h2><p>{esc(lines[0])}</p><table border='1' "
                     f"cellpadding='4' cellspacing='0'><tr><th>Framework</th><th>Action</th><th>To</th><th>Due</th>"
                     f"</tr>{rows}</table><p>{esc(inc.summary)}</p>")
        for to in recipients:
            self._send_email(tenant, to, subject, "\n".join(lines), html_body, ("breach", breach["id"]), urgent=True)
        self._chat(tenant, st, subject, "\n".join(lines[:8]), self._link("incidents", inc.id), ("breach", breach["id"]))

    def breach_reminder(self, tenant: str, breach: dict[str, Any], task: dict[str, Any]) -> None:
        st = self._settings(tenant)
        recipients = st.get("breach_recipients") or st.get("email", {}).get("recipients", [])
        subject = f"[ALA REMINDER] {task['framework_name']} deadline {task['due_at']}"
        text = (f"Breach {breach['id']} (incident {breach['incident_id']}): '{task['action']}' to {task['authority']} "
                f"is due {task['due_at']} and is not yet marked done.")
        for to in recipients:
            self._send_email(tenant, to, subject, text, f"<p>{esc(text)}</p>", ("breach", breach["id"]), urgent=True)
