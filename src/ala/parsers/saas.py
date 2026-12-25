"""Audit logs of cloud software: Microsoft 365, Google Workspace, Okta, GitHub and Bitbucket."""
from __future__ import annotations

import re
from typing import Any

from ..schema.event import Event, as_list, get, set_if, set_path
from ..util.net import norm_ip
from .base import ParseError, Parser, RawRecord, as_dict, as_text, to_float
from .cloud import _cap_native

_WRITE = re.compile(r"(?i)(add|create|new|set|update|delete|remove|change|modify|disable|enable|grant|revoke|reset|invite|"
                    r"share|upload|move|rename|restore|activate|deactivate|import|export|install|upgrade|assign|suspend)")


def _bare_ip(v: Any) -> str | None:
    """``1.2.3.4:443`` and ``[2001:db8::1]:443`` as they appear in Microsoft 365."""
    text = (as_text(v) or "").strip()
    if text.startswith("["):
        text = text[1:].split("]")[0]
    elif text.count(":") == 1:
        text = text.split(":")[0]
    return norm_ip(text)


class M365Parser(Parser):
    """Microsoft 365 unified audit log, as the Management Activity API returns it."""

    names = ("m365", "o365", "m365_audit")
    _SERVICES = {"exchange": "exchange", "securitycompliancecenter": "threat_management",
                 "threatintelligence": "threat_management", "microsoftcloudappsecurity": "threat_management"}

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        rows = doc if isinstance(doc, list) else [doc]
        out = []
        for r in rows:
            if isinstance(r, dict) and isinstance(r.get("AuditData"), (str, dict)):       # exported search results
                r = RawRecord(rec.tenant, rec.source_id, rec.source_type, r["AuditData"]).json()
            if isinstance(r, dict) and r.get("Operation"):
                out.append(self._one(rec, r))
        if not out:
            raise ParseError("not a Microsoft 365 audit record")
        return out

    def _one(self, rec: RawRecord, r: dict) -> Event:
        workload = as_text(r.get("Workload")) or "unknown"
        op = as_text(r["Operation"]) or "?"
        ev = self.make(rec, _utc(r.get("CreationTime")), original=r, raw_event_id=r.get("Id"), product="m365",
                       service=self._SERVICES.get(workload.lower(), "audit"), category="cloud_audit")
        set_if(ev, "user.name", as_text(r.get("UserId")))
        set_if(ev, "user.id", as_text(r.get("UserKey")))
        ip = _bare_ip(r.get("ClientIP") or r.get("ClientIPAddress") or r.get("ActorIpAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        params = {str(p.get("Name")): p.get("Value") for p in as_list(r.get("Parameters")) if isinstance(p, dict)}
        agent = r.get("UserAgent") or next((p.get("Value") for p in as_list(r.get("ExtendedProperties"))
                                            if isinstance(p, dict) and p.get("Name") == "UserAgent"), None)
        set_if(ev, "user_agent.original", as_text(agent))
        status = str(r.get("ResultStatus") or "").lower()
        login = op in ("UserLoggedIn", "UserLoginFailed")
        bad = op == "UserLoginFailed" or status in ("failed", "false", "failure")
        iam = workload == "AzureActiveDirectory"
        target = as_text(r.get("ObjectId"))
        ev["event"].update({
            "category": ["authentication"] if login else ["iam"] if iam else ["file"] if workload in (
                "SharePoint", "OneDrive") else ["email"] if workload == "Exchange" else ["configuration"],
            "type": ["start"] if login else ["change"] if _WRITE.search(op) else ["access"], "action": op,
            "provider": workload, "outcome": "failure" if bad else "success", "module": "m365", "dataset": "m365.audit"})
        if bad:
            set_if(ev, "error.code", as_text(r.get("LogonError") or r.get("ErrorNumber")) or "failed")
        if workload in ("SharePoint", "OneDrive"):
            set_if(ev, "file.path", target)
        elif iam:
            set_if(ev, "user.target.name", target)
        ev["cloud"] = {"provider": "m365", "account": {"id": as_text(r.get("OrganizationId"))}}
        native = {**r, "eventSource": workload, "eventName": as_text(r.get("Name")) or op,
                  "status": "failed" if bad else "success"}
        if params:
            native["params"] = params
        ev["ala"]["native"] = _cap_native(native)
        return ev


def _utc(v: Any) -> Any:
    """These timestamps are UTC but do not say so."""
    return v + "Z" if isinstance(v, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?", v) else v


class WorkspaceParser(Parser):
    """Google Workspace: Admin SDK reports, or the same events in Cloud Logging."""

    names = ("google_workspace", "gworkspace")

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if not isinstance(r, dict):
            raise ParseError("not a Google Workspace event")
        pp = as_dict(r.get("protoPayload"))
        if pp:
            app = str(pp.get("serviceName") or "").split(".")[0]
            who, ip, ts = get(pp, "authenticationInfo.principalEmail"), get(pp, "requestMetadata.callerIp"), r.get("timestamp")
            uid = r.get("insertId")
            found = get(pp, "metadata.event") or [{"eventName": pp.get("methodName")}]
            events = [(as_text(e.get("eventName")) or "", as_text(e.get("eventType")), {
                str(p.get("name")): p.get("value") for p in as_list(e.get("parameter")) if isinstance(p, dict)})
                for e in found if isinstance(e, dict)]
            if not events[0][0]:
                events = [(str(pp.get("methodName") or "").rsplit(".", 1)[-1], None, {})]
        else:
            app = str(get(r, "id.applicationName") or "")
            who, ip, ts = get(r, "actor.email"), r.get("ipAddress"), get(r, "id.time")
            uid = get(r, "id.uniqueQualifier")
            events = [(as_text(e.get("name")) or "", as_text(e.get("type")), {
                str(p.get("name")): p.get("value", p.get("multiValue", p.get("boolValue")))
                for p in as_list(e.get("parameters")) if isinstance(p, dict)})
                for e in as_list(r.get("events")) if isinstance(e, dict)]
        events = [e for e in events if e[0]]
        if not app or not events:
            raise ParseError("not a Google Workspace event")
        out = []
        for i, (name, kind, params) in enumerate(events):
            ev = self.make(rec, ts, original=r, raw_event_id=f"{uid}|{i}" if uid else None, product="gcp",
                           service=f"google_workspace.{app}", category="cloud_audit")
            set_if(ev, "user.name", as_text(who))
            if norm_ip(ip):
                set_path(ev, "source.ip", norm_ip(ip))
            login = app == "login" and name in ("login_success", "login_failure", "loginSuccess", "loginFailure")
            bad = name in ("login_failure", "loginFailure")
            ev["event"].update({"category": ["authentication"] if login else ["iam"] if app in ("admin", "login", "token")
                                else ["file"] if app == "drive" else ["configuration"], "type": ["start"] if login else
                                ["change"], "action": name, "provider": f"{app}.googleapis.com",
                                "outcome": "failure" if bad else "success", "module": "google_workspace",
                                "dataset": f"google_workspace.{app}"})
            set_if(ev, "user.target.name", as_text(params.get("USER_EMAIL") or params.get("user_email")))
            ev["cloud"] = {"provider": "google_workspace"}
            ev["ala"]["native"] = _cap_native({**{k.lower(): v for k, v in params.items()}, **params, "eventName": name,
                                               "eventType": kind, "eventService": f"{app}.googleapis.com",
                                               "serviceName": f"{app}.googleapis.com",
                                               "metadata": {"event": [{"eventName": name}]}})
            out.append(ev)
        return out


class OktaParser(Parser):
    names = ("okta",)

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        rows = doc if isinstance(doc, list) else [get(doc, "detail") or doc] if isinstance(doc, dict) else []
        out = [self._one(rec, r) for r in rows if isinstance(r, dict) and r.get("eventType") and r.get("uuid")]
        if not out:
            raise ParseError("not an Okta system log event")
        return out

    def _one(self, rec: RawRecord, r: dict) -> Event:
        kind = str(r["eventType"])
        ev = self.make(rec, r.get("published"), original=r, raw_event_id=r["uuid"], product="okta", service="okta",
                       category="cloud_audit")
        set_if(ev, "user.name", as_text(get(r, "actor.alternateId")))
        set_if(ev, "user.id", as_text(get(r, "actor.id")))
        ip = norm_ip(get(r, "client.ipAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        geo = as_dict(get(r, "client.geographicalContext"))
        set_if(ev, "source.geo.city_name", as_text(geo.get("city")))
        lat, lon = to_float(get(geo, "geolocation.lat")), to_float(get(geo, "geolocation.lon"))
        if lat is not None and lon is not None:
            set_path(ev, "source.geo.location", {"lat": lat, "lon": lon})
        set_if(ev, "user_agent.original", as_text(get(r, "client.userAgent.rawUserAgent")))
        result = str(get(r, "outcome.result") or "SUCCESS").upper()
        auth = kind.startswith(("user.authentication", "user.session.start", "policy.evaluate_sign_on"))
        target = next((t for t in as_list(r.get("target")) if isinstance(t, dict) and t.get("type") == "User"), None)
        if target:
            set_if(ev, "user.target.name", as_text(target.get("alternateId")))
        ev["event"].update({"category": ["authentication"] if auth else ["iam"], "type": ["start"] if auth else ["change"],
                            "action": kind, "provider": "okta", "outcome": "failure" if result in (
                                "FAILURE", "DENY", "ABANDONED") else "success", "module": "okta", "dataset": "okta.system"})
        set_if(ev, "event.reason", as_text(get(r, "outcome.reason")))
        ev["message"] = as_text(r.get("displayMessage")) or kind
        ev["cloud"] = {"provider": "okta"}
        ev["ala"]["native"] = _cap_native(r)
        return ev


class CodeHostParser(Parser):
    """GitHub organisation audit log and Bitbucket audit log."""

    names = ("github", "github_audit", "bitbucket", "bitbucket_audit")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        out = []
        for r in doc if isinstance(doc, list) else [doc]:
            if not isinstance(r, dict):
                continue
            if isinstance(r.get("auditType"), dict):
                t = r["auditType"]
                ts = r.get("timestamp")
                if isinstance(ts, dict):
                    ts = (to_float(ts.get("epochSecond")) or 0) + (to_float(ts.get("nano")) or 0) / 1e9
                out.append(self._event(rec, r, "bitbucket", ts, f"{t.get('category')}: {t.get('action')}",
                                       get(r, "author.name"), r.get("source") or r.get("ipAddress"), None))
            elif r.get("action"):
                out.append(self._event(rec, r, "github", r.get("@timestamp") or r.get("created_at"), str(r["action"]),
                                       r.get("actor"), r.get("actor_ip"), r.get("_document_id")))
        if not out:
            raise ParseError("not a code host audit record")
        return out

    def _event(self, rec: RawRecord, r: dict, product: str, ts: Any, action: str, who: Any, ip: Any, uid: Any) -> Event:
        ev = self.make(rec, ts, original=r, raw_event_id=uid, product=product, service="audit", category="cloud_audit")
        set_if(ev, "user.name", as_text(who))
        if norm_ip(ip):
            set_path(ev, "source.ip", norm_ip(ip))
        set_if(ev, "source.geo.country_iso_code", as_text(get(r, "actor_location.country_code")))
        set_if(ev, "user_agent.original", as_text(r.get("user_agent")))
        iam = action.split(".")[0] in ("org", "team", "personal_access_token", "business", "role")
        ev["event"].update({"category": ["iam"] if iam else ["configuration"], "type": ["change"], "action": action,
                            "provider": product, "outcome": "success", "module": product, "dataset": f"{product}.audit"})
        ev["cloud"] = {"provider": product, "account": {"id": as_text(r.get("org") or r.get("business"))}}
        ev["ala"]["native"] = _cap_native(r)
        return ev
