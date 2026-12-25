"""Cloud control-plane and identity logs: AWS, Azure / Entra ID, GCP and Kubernetes audit."""
from __future__ import annotations

import re
from typing import Any

from ..schema.event import Event, as_list, get, set_if, set_path
from ..util.net import norm_ip
from ..util.text import truncate
from .base import ParseError, Parser, RawRecord, SkipRecord, as_dict, as_text, to_int
from .network import external_alert, flow_fields

_IAM_SOURCES = {"iam.amazonaws.com", "sts.amazonaws.com", "organizations.amazonaws.com", "sso.amazonaws.com",
                "identitystore.amazonaws.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"}
_WRITE_VERBS = re.compile(r"^(Create|Delete|Attach|Detach|Put|Update|Add|Remove|Modify|Set|Enable|Disable|Stop|"
                          r"Start|Authorize|Revoke|Replace|Associate|Disassociate|Reset|Change|Upload|Import|Tag|"
                          r"Untag|Run|Terminate|Reboot|Restore|Deregister|Register)")
_NATIVE_MAX = 16384


def _cap_native(doc: dict[str, Any]) -> dict[str, Any]:
    from ..util.jsonutil import dumps
    if len(dumps(doc)) <= _NATIVE_MAX:
        return doc
    return {k: (v if len(dumps(v)) < 4096 else truncate(dumps(v), 4096)) for k, v in doc.items()}


# ----------------------------------------------------------------------------------- AWS
class CloudTrailParser(Parser):
    names = ("aws_cloudtrail", "cloudtrail", "aws:cloudtrail")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if isinstance(doc, dict) and "Records" in doc:
            records = doc["Records"]
        elif isinstance(doc, dict) and isinstance(doc.get("detail"), dict) and "eventName" in doc["detail"]:
            records = [doc["detail"]]
        elif isinstance(doc, list):
            records = doc
        else:
            records = [doc]
        out = [self._one(rec, r) for r in records if isinstance(r, dict) and r.get("eventName")]
        if not out:
            raise ParseError("no CloudTrail records")
        return out

    def _one(self, rec: RawRecord, r: dict) -> Event:
        ev = self.make(rec, r.get("eventTime"), original=r, raw_event_id=r.get("eventID"), product="aws",
                       service="cloudtrail", category="cloud_audit")
        uid = as_dict(r.get("userIdentity"))
        utype = as_text(uid.get("type"))
        arn = as_text(uid.get("arn")) or ""
        account = r.get("recipientAccountId") or uid.get("accountId")
        ev["cloud"] = {"provider": "aws", "region": r.get("awsRegion"), "account": {"id": account}}
        name, roles = None, None
        if utype == "Root":
            name = "root"
        elif utype == "AssumedRole":
            parts = arn.split("/")
            name = parts[-1] if len(parts) >= 3 else get(uid, "sessionContext.sessionIssuer.userName")
            roles = [parts[1]] if len(parts) >= 3 else None
        elif utype == "AWSService":
            name = uid.get("invokedBy")
        else:
            name = uid.get("userName") or (arn.split("/")[-1] if "/" in arn else None)
        set_if(ev, "user.name", name)
        set_if(ev, "user.id", uid.get("principalId"))
        if roles:
            set_path(ev, "user.roles", roles)
        set_if(ev, "ala.cloud_identity", arn or None)
        if uid.get("accountId") == "ANONYMOUS_PRINCIPAL" or utype == "AWSAccount" and not (arn or uid.get("principalId")):
            set_path(ev, "ala.anonymous", True)
        src = r.get("sourceIPAddress")
        ip = norm_ip(src)
        if ip:
            set_path(ev, "source.ip", ip)
        elif src:
            set_path(ev, "source.address", src)
        set_if(ev, "user_agent.original", r.get("userAgent"))
        action = as_text(r.get("eventName"))
        provider = as_text(r.get("eventSource"))
        error = as_text(r.get("errorCode"))
        outcome = "failure" if error else "success"
        ev["event"].update({"action": action, "provider": provider, "module": "aws", "dataset": "aws.cloudtrail"})
        if error:
            set_path(ev, "error.code", error)
            set_if(ev, "error.message", truncate(r.get("errorMessage"), 500))
        if provider == "signin.amazonaws.com":
            res = get(r, "responseElements.ConsoleLogin")
            if res:
                outcome = "success" if res == "Success" else "failure"
            ev["event"].update({"category": ["authentication"], "type": ["start"]})
            mfa = get(r, "additionalEventData.MFAUsed")
            if mfa:
                set_path(ev, "ala.mfa_used", mfa == "Yes")
        elif provider in _IAM_SOURCES:
            ev["event"].update({"category": ["iam"], "type": ["change" if _WRITE_VERBS.match(action or "") else "info"]})
        elif provider == "s3.amazonaws.com" and action in ("GetObject", "PutObject", "DeleteObject", "CopyObject"):
            ev["event"].update({"category": ["file"], "type": ["access" if action == "GetObject" else "change"]})
            set_if(ev, "file.path", "s3://" + str(get(r, "requestParameters.bucketName", "")) + "/" +
                   str(get(r, "requestParameters.key", "")))
        else:
            ev["event"].update({"category": ["configuration"] if _WRITE_VERBS.match(action or "") else ["api"],
                                "type": ["change"] if _WRITE_VERBS.match(action or "") else ["info"]})
        ev["event"]["outcome"] = outcome
        ev["aws"] = {"cloudtrail": {"event_type": r.get("eventType"), "read_only": r.get("readOnly"),
                                    "user_identity": {"type": utype, "arn": arn,
                                                      "access_key_id": uid.get("accessKeyId"),
                                                      "mfa_authenticated": get(uid, "sessionContext.attributes."
                                                                                    "mfaAuthenticated")},
                                    "request_parameters": truncate(_dump(r.get("requestParameters")), 2048),
                                    "error_code": error}}
        ev["ala"]["native"] = _cap_native(r)
        return ev


def _dump(v: Any) -> str:
    from ..util.jsonutil import dumps
    return "" if v is None else dumps(v)


class VPCFlowParser(Parser):
    names = ("aws_vpcflow", "vpcflow", "vpc_flow")
    DEFAULT = ["version", "account-id", "interface-id", "srcaddr", "dstaddr", "srcport", "dstport", "protocol",
               "packets", "bytes", "start", "end", "action", "log-status"]

    def __init__(self) -> None:
        self._fields = list(self.DEFAULT)

    def parse(self, rec: RawRecord) -> list[Event]:
        line = rec.text().strip()
        if line.startswith("version ") or line.startswith("account-id "):
            self._fields = line.split()
            raise SkipRecord()
        vals = line.split()
        if len(vals) < 5:
            raise ParseError("short VPC flow record")
        d = dict(zip(self._fields, vals))
        if d.get("log-status") in ("NODATA", "SKIPDATA") or d.get("srcaddr") in (None, "-"):
            raise SkipRecord()
        ev = self.make(rec, d.get("start"), original=line, product="aws", service="vpcflow", category="firewall")
        dur = None
        try:
            dur = int(d.get("end", 0)) - int(d.get("start", 0))
        except ValueError:
            pass
        flow_fields(ev, src=d.get("srcaddr"), sport=d.get("srcport"), dst=d.get("dstaddr"), dport=d.get("dstport"),
                    transport=d.get("protocol"), bytes_out=d.get("bytes"), pkts_out=d.get("packets"),
                    duration_s=dur, allowed=d.get("action") == "ACCEPT",
                    action="vpc-flow-" + str(d.get("action", "")).lower())
        ev["cloud"] = {"provider": "aws", "account": {"id": d.get("account-id")}}
        set_if(ev, "observer.ingress.interface.name", d.get("interface-id"))
        return [ev]


GUARDDUTY_TACTIC = {
    "Backdoor": "command-and-control", "CredentialAccess": "credential-access", "CryptoCurrency": "impact",
    "DefenseEvasion": "stealth", "Discovery": "discovery", "Execution": "execution",
    "Exfiltration": "exfiltration", "Impact": "impact", "InitialAccess": "initial-access",
    "Persistence": "persistence", "PrivilegeEscalation": "privilege-escalation", "Recon": "reconnaissance",
    "Stealth": "stealth", "Trojan": "command-and-control", "UnauthorizedAccess": "initial-access",
}


class GuardDutyParser(Parser):
    names = ("aws_guardduty", "guardduty")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        f = doc.get("detail") if isinstance(doc, dict) and isinstance(doc.get("detail"), dict) else doc
        if not isinstance(f, dict) or "type" not in f:
            raise ParseError("not a GuardDuty finding")
        ev = self.make(rec, f.get("updatedAt") or f.get("createdAt"), original=f, raw_event_id=f.get("id"),
                       product="aws", service="guardduty")
        ev["cloud"] = {"provider": "aws", "region": f.get("region"), "account": {"id": f.get("accountId")}}
        ftype = f["type"]
        purpose = ftype.split(":", 1)[0]
        sev = float(f.get("severity") or 0)
        remote = (get(f, "service.action.networkConnectionAction.remoteIpDetails.ipAddressV4")
                  or get(f, "service.action.awsApiCallAction.remoteIpDetails.ipAddressV4")
                  or get(f, "service.action.portProbeAction.portProbeDetails.0.remoteIpDetails.ipAddressV4"))
        if remote:
            set_path(ev, "source.ip", remote)
        set_if(ev, "user.name", get(f, "resource.accessKeyDetails.userName"))
        set_if(ev, "host.name", get(f, "resource.instanceDetails.instanceId"))
        tactic = GUARDDUTY_TACTIC.get(purpose)
        external_alert(ev, source="guardduty", sig_id=ftype, name=f.get("title") or ftype,
                       severity=int(min(100, max(10, sev * 10))), category=purpose,
                       tactics=[tactic] if tactic else [])
        ev["event"].update({"category": ["intrusion_detection"], "type": ["info"], "action": "guardduty-finding"})
        ev["ala"]["native"] = _cap_native(f)
        return [ev]


# --------------------------------------------------------------------------------- Azure
_UPN_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
_NAME_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"


class AzureParser(Parser):
    names = ("azure", "azure_signin", "azure_activity", "azure_audit", "entra_signin", "entra_audit", "aad")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        records = doc.get("records") if isinstance(doc, dict) and isinstance(doc.get("records"), list) else (
            doc if isinstance(doc, list) else [doc])
        out = []
        for r in records:
            if not isinstance(r, dict):
                continue
            cat = str(r.get("category") or r.get("Category") or "")
            props = r.get("properties") if isinstance(r.get("properties"), dict) else r
            if "SignIn" in cat or ("userPrincipalName" in props and ("status" in props or "resultType" in r)
                                   and "activityDisplayName" not in props):
                out.append(self._signin(rec, r, props))
            elif cat in ("AuditLogs",) or "activityDisplayName" in props:
                out.append(self._audit(rec, r, props))
            elif "operationName" in r or "OperationNameValue" in r:
                out.append(self._activity(rec, r))
        if not out:
            raise ParseError("not a recognised Azure / Entra ID record")
        return out

    def _signin(self, rec: RawRecord, r: dict, p: dict) -> Event:
        ev = self.make(rec, p.get("createdDateTime") or r.get("time"), original=r, raw_event_id=p.get("id"),
                       product="azure", service="signinlogs", category="cloud_audit")
        err = get(p, "status.errorCode")
        if err is None and "resultType" in r:
            err = r.get("resultType")
        ok = str(err) in ("0", "None", "")
        set_if(ev, "user.name", p.get("userPrincipalName"))
        set_if(ev, "user.id", p.get("userId"))
        ip = norm_ip(p.get("ipAddress") or r.get("callerIpAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        loc = p.get("location") or {}
        if isinstance(loc, dict):
            set_if(ev, "source.geo.country_iso_code", loc.get("countryOrRegion"))
            set_if(ev, "source.geo.city_name", loc.get("city"))
            lat, lon = get(loc, "geoCoordinates.latitude"), get(loc, "geoCoordinates.longitude")
            if lat is not None and lon is not None:
                set_path(ev, "source.geo.location", {"lat": lat, "lon": lon})
        set_if(ev, "user_agent.original", p.get("userAgent"))
        ev["event"].update({"category": ["authentication"], "type": ["start"], "action": "azure-signin",
                            "outcome": "success" if ok else "failure", "module": "azure",
                            "dataset": "azure.signinlogs"})
        if not ok:
            set_path(ev, "error.code", str(err))
            set_if(ev, "event.reason", get(p, "status.failureReason"))
        ev["azure"] = {"signinlogs": {"app_display_name": p.get("appDisplayName"),
                                      "client_app_used": p.get("clientAppUsed"),
                                      "conditional_access_status": p.get("conditionalAccessStatus"),
                                      "authentication_requirement": p.get("authenticationRequirement"),
                                      "risk_level_during_signin": p.get("riskLevelDuringSignIn"),
                                      "is_interactive": p.get("isInteractive")}}
        req = str(p.get("authenticationRequirement") or "")
        if req:
            ev["ala"]["mfa_used"] = req == "multiFactorAuthentication"
        ev["cloud"] = {"provider": "azure"}
        ev["ala"]["native"] = _cap_native(p)
        return ev

    def _audit(self, rec: RawRecord, r: dict, p: dict) -> Event:
        ev = self.make(rec, p.get("activityDateTime") or r.get("time"), original=r, raw_event_id=p.get("id"),
                       product="azure", service="auditlogs", category="cloud_audit")
        initiator = get(p, "initiatedBy.user.userPrincipalName") or get(p, "initiatedBy.app.displayName")
        set_if(ev, "user.name", initiator)
        ip = norm_ip(get(p, "initiatedBy.user.ipAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        targets = as_list(p.get("targetResources"))
        if targets and isinstance(targets[0], dict):
            set_if(ev, "user.target.name", targets[0].get("userPrincipalName") or targets[0].get("displayName"))
        activity = p.get("activityDisplayName") or r.get("operationName")
        result = str(p.get("result") or r.get("resultType") or "success").lower()
        ev["event"].update({"category": ["iam"], "type": ["change"], "action": activity,
                            "outcome": "success" if result in ("success", "0") else "failure",
                            "module": "azure", "dataset": "azure.auditlogs"})
        ev["cloud"] = {"provider": "azure"}
        ev["ala"]["native"] = _cap_native(p)
        return ev

    def _activity(self, rec: RawRecord, r: dict) -> Event:
        op = r.get("operationName") or r.get("OperationNameValue")
        if isinstance(op, dict):
            op = op.get("value")
        status = str(r.get("resultType") or r.get("ActivityStatusValue") or get(r, "status.value") or "").lower()
        corr = r.get("correlationId") or r.get("CorrelationId")        # shared by all steps of one operation
        ev = self.make(rec, r.get("time") or r.get("TimeGenerated") or r.get("eventTimestamp"), original=r,
                       raw_event_id=r.get("eventDataId") or r.get("EventDataId") or corr and f"{corr}|{op}|{status}",
                       product="azure", service="activitylogs", category="cloud_audit")
        claims = as_dict(get(r, "identity.claims") or r.get("claims"))
        caller = r.get("caller") or r.get("Caller") or claims.get(_UPN_CLAIM) or claims.get(_NAME_CLAIM)
        set_if(ev, "user.name", caller)
        ip = norm_ip(r.get("callerIpAddress") or r.get("CallerIpAddress") or get(r, "httpRequest.clientIpAddress")
                     or claims.get("ipaddr"))
        if ip:
            set_path(ev, "source.ip", ip)
        opl = str(op or "").upper()
        category = ["iam"] if "MICROSOFT.AUTHORIZATION" in opl else ["configuration"]
        ev["event"].update({"category": category, "type": ["change"], "action": op,
                            "outcome": "failure" if status in ("failure", "failed") else "success",
                            "module": "azure", "dataset": "azure.activitylogs"})
        set_if(ev, "cloud.provider", "azure")
        rid = as_text(r.get("resourceId") or r.get("ResourceId")) or ""
        set_if(ev, "cloud.account.id", (re.search(r"(?i)/subscriptions/([^/]+)", rid) or [None, None])[1])
        set_if(ev, "azure.resource.id", rid)
        ev["ala"]["native"] = _cap_native(r)
        return ev


# ----------------------------------------------------------------------------------- GCP
class GCPAuditParser(Parser):
    names = ("gcp_audit", "gcp", "google_cloud_audit")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if isinstance(doc, dict) and isinstance(doc.get("message"), dict) and "data" in doc["message"]:
            raise ParseError("base64 Pub/Sub envelope: decode before ingest")
        r = doc
        pp = r.get("protoPayload") if isinstance(r, dict) else None
        if not isinstance(pp, dict):
            raise ParseError("not a GCP audit log entry")
        ev = self.make(rec, r.get("timestamp") or r.get("receiveTimestamp"), original=r,
                       raw_event_id=r.get("insertId"), product="gcp", service="gcp.audit",
                       category="cloud_audit")
        set_if(ev, "user.name", get(pp, "authenticationInfo.principalEmail"))
        ip = norm_ip(get(pp, "requestMetadata.callerIp"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "user_agent.original", get(pp, "requestMetadata.callerSuppliedUserAgent"))
        method = as_text(pp.get("methodName"))
        code = get(pp, "status.code")
        ok = code in (None, 0, "0")
        svc = as_text(pp.get("serviceName"))
        category = ["iam"] if svc in _IAM_SOURCES or "SetIamPolicy" in str(method) else ["configuration"]
        ev["event"].update({"category": category, "type": ["change"], "action": method, "provider": svc,
                            "outcome": "success" if ok else "failure", "module": "gcp", "dataset": "gcp.audit"})
        ev["cloud"] = {"provider": "gcp", "project": {"id": get(r, "resource.labels.project_id")}}
        set_if(ev, "gcp.audit.resource_name", pp.get("resourceName"))
        if not ok:
            set_path(ev, "error.code", str(code))
            set_if(ev, "error.message", get(pp, "status.message"))
        ev["ala"]["native"] = _cap_native({**pp, "logName": r.get("logName"), "resource": r.get("resource")})
        return [ev]


# ---------------------------------------------------------------------------- Kubernetes
class K8sAuditParser(Parser):
    names = ("k8s_audit", "kubernetes_audit", "kube_audit")

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if not isinstance(r, dict) or r.get("kind") != "Event" or "verb" not in r:
            raise ParseError("not a Kubernetes audit event")
        if r.get("stage") not in (None, "ResponseComplete", "Panic"):
            raise SkipRecord()
        ev = self.make(rec, r.get("stageTimestamp") or r.get("requestReceivedTimestamp"), original=r,
                       raw_event_id=r.get("auditID"), product="kubernetes", service="audit",
                       category="cloud_audit")
        obj = as_dict(r.get("objectRef"))
        resource = as_text(obj.get("resource")) or ""
        sub = as_text(obj.get("subresource"))
        verb = as_text(r.get("verb"))
        action = f"{verb}:{resource}" + (f"/{sub}" if sub else "")
        set_if(ev, "user.name", get(r, "user.username"))
        groups = get(r, "user.groups")
        if groups:
            set_path(ev, "user.group.name", groups)
        ips = as_list(r.get("sourceIPs"))
        if isinstance(ips, list) and ips:
            ip = norm_ip(ips[0])
            if ip:
                set_path(ev, "source.ip", ip)
        set_if(ev, "user_agent.original", r.get("userAgent"))
        code = get(r, "responseStatus.code")
        ok = code is None or (to_int(code) or 0) < 400
        category = ["iam"] if resource in ("roles", "rolebindings", "clusterroles", "clusterrolebindings",
                                           "serviceaccounts") else (["process"] if sub in ("exec", "attach")
                                                                    else ["configuration"])
        ev["event"].update({"category": category, "type": ["change"] if verb not in ("get", "list", "watch")
                            else ["access"], "action": action, "outcome": "success" if ok else "failure",
                            "module": "kubernetes", "dataset": "kubernetes.audit"})
        ev["orchestrator"] = {"type": "kubernetes", "namespace": obj.get("namespace"),
                              "resource": {"type": resource, "name": obj.get("name")},
                              "api_version": obj.get("apiVersion")}
        ev["ala"]["native"] = _cap_native(r)
        return [ev]
