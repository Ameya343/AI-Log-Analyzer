"""Logs of individual cloud services: storage, load balancers, CDN, WAF, DNS, network flows, key vaults and the
findings of the vendors' own security products."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

from ..schema.event import Event, as_list, get, set_if, set_path
from ..util.net import norm_ip
from ..util.text import truncate
from .base import ParseError, Parser, RawRecord, SkipRecord, as_dict, as_text, to_float, to_int
from .cloud import _cap_native
from .dns import dns_fields
from .network import external_alert, flow_fields
from .web import W3CReader, quoted_fields, web_event

SEVERITY = {"critical": 95, "high": 80, "serious": 80, "medium": 55, "moderate": 55, "suspicious": 55, "low": 30,
            "informational": 10, "information": 10, "remind": 20, "unknown": 40}


def severity_score(value: Any) -> int:
    n = to_float(value)
    if n is not None:
        return int(max(5, min(100, n * 10 if n <= 10 else n)))
    return SEVERITY.get(str(value or "").strip().lower(), 40)


def techniques_in(value: Any) -> list[str]:
    """ATT&CK IDs named anywhere in the vendor's own mapping."""
    return list(dict.fromkeys(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(value or "")[:4000])))[:10]


def finding(ev: Event, *, source: str, sig_id: Any, name: Any, severity: Any, category: Any = None, native: dict,
            techniques: Any = None, tactics: list[str] | None = None) -> Event:
    external_alert(ev, source=source, sig_id=sig_id, name=name, severity=severity_score(severity), category=category,
                   techniques=techniques_in(techniques), tactics=tactics)
    ev["event"].update({"category": ["intrusion_detection"], "type": ["info"], "action": f"{source}-finding"})
    ev["ala"]["native"] = _cap_native(native)
    return ev


# ----------------------------------------------------------------------------------- AWS
class S3AccessParser(Parser):
    """S3 server access logs."""

    names = ("aws_s3_access",)

    def parse(self, rec: RawRecord) -> list[Event]:
        f = quoted_fields(rec.text().strip())
        if len(f) < 17:
            raise ParseError("short S3 access log record")
        m = re.match(r"(\d{2})/(\w{3})/(\d{4}):(\S+) ([+-]\d{2})(\d{2})$", f[2])
        if not m:
            raise ParseError("not an S3 access log record")
        from .web import _clf_time
        ev = self.make(rec, _clf_time(f[2]), original=rec.text(), raw_event_id=f[5], product="aws", service="s3access")
        op, key = f[6], unquote(f[7]) if f[7] != "-" else ""
        method, _, rest = f[8].partition(" ")
        web_event(ev, client=f[3], method=method, url=rest.rsplit(" HTTP/", 1)[0] or None, status=f[9], agent=f[16],
                  referrer=f[15], sent=f[11], host=f[22] if len(f) > 22 else None)
        requester = f[4]
        set_if(ev, "user.name", None if requester == "-" else requester.split("/")[-1].split(":")[-1])
        if requester == "-":
            set_path(ev, "ala.anonymous", True)
        else:
            set_path(ev, "ala.cloud_identity", requester)
        verb = op.split(".")
        ev["event"].update({"action": op, "category": ["file"], "provider": "s3.amazonaws.com", "module": "aws",
                            "type": ["access" if len(verb) > 1 and verb[1] in ("GET", "HEAD") else "change"]})
        set_if(ev, "file.path", f"s3://{f[1]}/{key}")
        set_if(ev, "error.code", None if f[10] == "-" else f[10])
        ev["cloud"] = {"provider": "aws"}
        ev["ala"]["native"] = {"bucket": f[1], "operation": op, "key": key, "requester": requester, "error": f[10]}
        return [ev]


class ELBParser(Parser):
    """Application and classic load balancer access logs."""

    names = ("aws_alb", "aws_elb")
    _TYPES = ("http", "https", "h2", "grpcs", "ws", "wss")

    def parse(self, rec: RawRecord) -> list[Event]:
        f = quoted_fields(rec.text().strip())
        if f and f[0] in self._TYPES and len(f) >= 17:
            ts, client, target, status, received, sent, req, agent = f[1], f[3], f[4], f[8], f[10], f[11], f[12], f[13]
            host = f[18] if len(f) > 18 else None
        elif len(f) >= 13 and re.match(r"\d{4}-\d{2}-\d{2}T", f[0]):
            ts, client, target, status, received, sent, req, agent = f[0], f[2], f[3], f[7], f[9], f[10], f[11], f[12]
            host = None
        else:
            raise ParseError("not a load balancer access log")
        ev = self.make(rec, ts, original=rec.text(), product="aws", service="elb")
        method, _, rest = req.partition(" ")
        web_event(ev, client=client.rsplit(":", 1)[0], method=method, url=re.sub(r":(80|443)(?=/)", "", rest.rsplit(" HTTP/", 1)[0], count=1),
                  status=status, agent=agent, sent=sent, received=received, server=target.rsplit(":", 1)[0], host=host)
        ev["cloud"] = {"provider": "aws"}
        return [ev]


class CloudFrontParser(Parser):
    names = ("aws_cloudfront",)
    _DEFAULT = ("date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) "
                "cs(User-Agent) cs-uri-query cs(Cookie) x-edge-result-type x-edge-request-id x-host-header cs-protocol "
                "cs-bytes time-taken x-forwarded-for ssl-protocol ssl-cipher x-edge-response-result-type "
                "cs-protocol-version fle-status fle-encrypted-fields c-port time-to-first-byte "
                "x-edge-detailed-result-type sc-content-type sc-content-len sc-range-start sc-range-end")

    def __init__(self) -> None:
        self._w3c = W3CReader(self._DEFAULT)

    def parse(self, rec: RawRecord) -> list[Event]:
        d = self._w3c.row(rec.text().rstrip("\r\n"))
        ev = self.make(rec, f"{d.get('date')}T{d.get('time')}Z", original=rec.text(),
                       raw_event_id=d.get("x-edge-request-id"), product="aws", service="cloudfront")
        q = d.get("cs-uri-query", "-")
        web_event(ev, client=d.get("c-ip"), method=d.get("cs-method"),
                  url=(d.get("cs-uri-stem") or "/") + ("" if q in ("-", "") else "?" + q),
                  host=d.get("x-host-header") or d.get("cs(host)"), status=d.get("sc-status"),
                  agent=unquote(d.get("cs(user-agent)", "-")), referrer=unquote(d.get("cs(referer)", "-")),
                  sent=d.get("sc-bytes"), received=d.get("cs-bytes"), content_type=d.get("sc-content-type"))
        ev["cloud"] = {"provider": "aws"}
        return [ev]


class WAFParser(Parser):
    names = ("aws_waf",)

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        req = as_dict(r.get("httpRequest")) if isinstance(r, dict) else {}
        if not req or "webaclId" not in r:
            raise ParseError("not an AWS WAF log record")
        ev = self.make(rec, r.get("timestamp"), original=r, raw_event_id=req.get("requestId"), product="aws",
                       service="waf")
        head = {str(h.get("name", "")).lower(): h.get("value") for h in as_list(req.get("headers")) if isinstance(h, dict)}
        args = as_text(req.get("args"))
        blocked = r.get("action") in ("BLOCK", "CAPTCHA", "CHALLENGE")
        web_event(ev, client=req.get("clientIp"), method=req.get("httpMethod"),
                  url=str(req.get("uri") or "/") + (f"?{args}" if args else ""), host=head.get("host"),
                  agent=head.get("user-agent"), referrer=head.get("referer"), blocked=blocked)
        set_if(ev, "source.geo.country_iso_code", req.get("country"))
        ev["cloud"] = {"provider": "aws"}
        rule = as_text(r.get("terminatingRuleId"))
        if blocked and rule and rule != "Default_Action":
            set_path(ev, "rule", {"id": rule, "name": f"WAF rule {rule}"})
        ev["ala"]["native"] = _cap_native(r)
        return [ev]


class ResolverParser(Parser):
    """Route 53 Resolver query logs."""

    names = ("aws_route53_resolver",)

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if not isinstance(r, dict) or "query_name" not in r:
            raise ParseError("not a Route 53 Resolver query log")
        ev = self.make(rec, r.get("query_timestamp"), original=r, product="aws", service="route53resolver",
                       category="dns")
        answers = [{"type": as_text(a.get("Type")), "data": as_text(a.get("Rdata"))} for a in as_list(r.get("answers"))
                   if isinstance(a, dict)]
        dns_fields(ev, str(r["query_name"]), as_text(r.get("query_type")), as_text(r.get("rcode")), answers,
                   client=r.get("srcaddr"), dns_type="answer")
        set_if(ev, "cloud.instance.id", get(r, "srcids.instance"))
        ev["cloud"] = {**as_dict(ev.get("cloud")), "provider": "aws", "region": r.get("region"),
                       "account": {"id": r.get("account_id")}}
        action = as_text(r.get("firewall_rule_action"))
        if action == "BLOCK":
            ev["event"]["type"] = ["denied"]
        ev["ala"]["native"] = _cap_native(r)
        return [ev]


class SecurityHubParser(Parser):
    """AWS Security Hub findings (ASFF): GuardDuty, Inspector, Macie, partner products and compliance checks."""

    names = ("aws_securityhub",)

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        d = as_dict(doc.get("detail")) if isinstance(doc, dict) else {}
        found = d.get("findings") or (doc.get("Findings") if isinstance(doc, dict) else None) or [doc]
        out = [self._one(rec, f) for f in found if isinstance(f, dict) and f.get("Id") and f.get("Title")]
        if not out:
            raise ParseError("no Security Hub findings")
        return out

    def _one(self, rec: RawRecord, f: dict) -> Event:
        fid = str(f["Id"])
        product = as_text(f.get("ProductName")) or str(f.get("ProductArn") or "").rsplit("/", 1)[-1] or "Security Hub"
        if product.lower() == "guardduty":
            fid = fid.rsplit("/", 1)[-1]                     # the ID GuardDuty itself uses, so both copies are one event
        ev = self.make(rec, f.get("UpdatedAt") or f.get("CreatedAt"), original=f, raw_event_id=fid, product="aws",
                       service="securityhub")
        res = next((r for r in as_list(f.get("Resources")) if isinstance(r, dict)), {})
        ev["cloud"] = {"provider": "aws", "region": res.get("Region") or f.get("Region"),
                       "account": {"id": f.get("AwsAccountId")}}
        ip = norm_ip(get(f, "Action.AwsApiCallAction.RemoteIpDetails.IpAddressV4")
                     or get(f, "Action.NetworkConnectionAction.RemoteIpDetails.IpAddressV4")
                     or get(f, "Network.SourceIpV4"))
        if ip:
            set_path(ev, "source.ip", ip)
        rid = as_text(res.get("Id")) or ""
        rtype = as_text(res.get("Type")) or ""
        if rtype == "AwsEc2Instance":
            set_if(ev, "host.name", rid.rsplit("/", 1)[-1] or None)
        elif rtype in ("AwsIamUser", "AwsIamAccessKey", "AwsIamRole"):
            set_if(ev, "user.name", get(res, "Details.AwsIamAccessKey.PrincipalName") or rid.rsplit("/", 1)[-1] or None)
        set_if(ev, "cloud.resource.id", rid or None)
        compliance = get(f, "Compliance.Status")
        types = [t for t in as_list(f.get("Types")) if isinstance(t, str)]
        ev["ala"]["native"] = _cap_native(f)
        if compliance:                                       # a configuration check, not an attack
            ev["event"].update({"category": ["configuration"], "type": ["info"], "action": "compliance-check",
                                "outcome": "failure" if compliance == "FAILED" else "success"})
            ev["rule"] = {"id": as_text(f.get("GeneratorId")) or "check", "name": truncate(str(f["Title"]), 300)}
            return ev
        return finding(ev, source=f"securityhub-{product.lower().replace(' ', '-')}"[:60], sig_id=f.get("GeneratorId"),
                       name=f["Title"], severity=get(f, "Severity.Label") or get(f, "Severity.Normalized"),
                       category=types[0] if types else None, native=f, techniques=types)


# --------------------------------------------------------------------------------- Azure
class AzureFlowParser(Parser):
    """NSG flow logs and virtual network flow logs: one record holds many flows."""

    names = ("azure_nsg_flow", "azure_vnet_flow")
    MAX_FLOWS = 5000

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        records = doc.get("records") if isinstance(doc, dict) and isinstance(doc.get("records"), list) else [doc]
        out: list[Event] = []
        for r in records:
            if not isinstance(r, dict):
                continue
            groups = [(as_text(g.get("rule")), f.get("flowTuples")) for g in as_list(get(r, "properties.flows"))
                      if isinstance(g, dict) for f in as_list(g.get("flows")) if isinstance(f, dict)]
            groups += [(as_text(g.get("rule")), g.get("flowTuples")) for f in as_list(get(r, "flowRecords.flows"))
                       if isinstance(f, dict) for g in as_list(f.get("flowGroups")) if isinstance(g, dict)]
            for rule, tuples in groups:
                for t in as_list(tuples):
                    if len(out) >= self.MAX_FLOWS:
                        raise ParseError("too many flows in one record")
                    ev = self._flow(rec, r, rule, str(t).split(","))
                    if ev:
                        out.append(ev)
        if not out:
            raise SkipRecord()
        return out

    def _flow(self, rec: RawRecord, r: dict, rule: str | None, v: list[str]) -> Event | None:
        if len(v) < 8:
            return None
        vnet = len(v[0]) > 11 and v[5] in ("6", "17", "1")                   # milliseconds and protocol numbers
        ts = (to_float(v[0]) or 0) / (1000 if len(v[0]) > 11 else 1)
        ev = self.make(rec, ts, original=",".join(v), product="azure", service="networkflow", category="firewall")
        if vnet:
            allowed, stats = v[7] != "D", v[9:13]
        else:
            allowed, stats = v[7] == "A", v[9:13]
        stats += [""] * (4 - len(stats))
        flow_fields(ev, src=v[1], sport=v[3], dst=v[2], dport=v[4], transport={"T": "tcp", "U": "udp"}.get(v[5], v[5]),
                    pkts_out=stats[0], bytes_out=stats[1], pkts_in=stats[2], bytes_in=stats[3], allowed=allowed,
                    action="azure-flow-" + ("allowed" if allowed else "denied"))
        set_path(ev, "network.direction", "inbound" if v[6] == "I" else "outbound")
        rid = as_text(r.get("resourceId") or r.get("flowLogResourceID")) or ""
        m = re.search(r"(?i)/subscriptions/([^/]+)", rid)
        ev["cloud"] = {"provider": "azure", "account": {"id": m[1] if m else None}}
        set_if(ev, "rule.name", rule)
        return ev


class AzureResourceParser(Parser):
    """Resource logs (diagnostic settings): Key Vault, Storage, firewall, web front ends, AKS audit."""

    names = ("azure_resource",)
    _WEB = ("applicationgatewayaccesslog", "frontdooraccesslog", "appservicehttplogs", "applicationgatewayfirewalllog",
            "frontdoorwebapplicationfirewalllog")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        records = doc.get("records") if isinstance(doc, dict) and isinstance(doc.get("records"), list) else [doc]
        out: list[Event] = []
        for r in records:
            if isinstance(r, dict):
                out += self._one(rec, r)
        if not out:
            raise ParseError("not an Azure resource log")
        return out

    def _one(self, rec: RawRecord, r: dict) -> list[Event]:
        cat = str(r.get("category") or r.get("Category") or r.get("Type") or "")
        low = cat.lower()
        if low in ("kube-audit", "kube-audit-admin"):
            from .cloud import K8sAuditParser
            body = get(r, "properties.log") or r.get("log_s")
            sub = RawRecord(rec.tenant, rec.source_id, "k8s_audit", body, rec.received_at, meta=rec.meta)
            try:
                return K8sAuditParser().parse(sub)
            except SkipRecord:
                return []
        if low in ("networksecuritygroupflowevent", "flowlogflowevent"):
            return AzureFlowParser().parse(RawRecord(rec.tenant, rec.source_id, "azure_nsg_flow", r, rec.received_at,
                                                     meta=rec.meta))
        p = r["properties"] if isinstance(r.get("properties"), dict) else r
        op = r.get("operationName") or r.get("OperationName") or cat
        if not cat or not op:
            return []
        rid = as_text(r.get("resourceId") or r.get("ResourceId") or r.get("_ResourceId")) or ""
        service = {"auditevent": "keyvault", "storageread": "storage", "storagewrite": "storage",
                   "storagedelete": "storage", "storagebloblogs": "storage"}.get(low) or (
            "web" if low in self._WEB else "firewall" if low.startswith("azurefirewall") or low.startswith("azfw") else
            low[:60])
        ev = self.make(rec, r.get("time") or r.get("TimeGenerated"), original=r,
                       raw_event_id=r.get("correlationId") and f"{r['correlationId']}|{op}", product="azure", service=service)
        m = re.search(r"(?i)/subscriptions/([^/]+)", rid)
        ev["cloud"] = {"provider": "azure", "account": {"id": m[1] if m else None}}
        set_if(ev, "azure.resource.id", rid or None)
        ip = as_text(r.get("callerIpAddress") or r.get("CallerIpAddress") or p.get("clientIP") or p.get("clientIp")
                     or p.get("SourceIp") or p.get("CIp")) or ""
        ip = ip.rsplit(":", 1)[0] if ip.count(":") == 1 else ip
        status = to_int(r.get("statusCode") or r.get("StatusCode") or p.get("httpStatus") or p.get("httpStatusCode")
                        or p.get("ScStatus"))
        if low in self._WEB:
            query = as_text(p.get("requestQuery") or p.get("CsUriQuery"))
            url = as_text(p.get("requestUri") or p.get("CsUriStem")) or "/"
            web_event(ev, client=ip, method=p.get("httpMethod") or p.get("CsMethod"),
                      url=url + (f"?{query}" if query and "?" not in url else ""), status=status,
                      host=p.get("host") or p.get("hostname") or p.get("CsHost"),
                      agent=p.get("userAgent") or p.get("UserAgent"),
                      blocked=str(p.get("action") or "").lower() in ("blocked", "block"))
        elif service == "firewall" and (p.get("SourceIp") or p.get("DestinationIp")):
            flow_fields(ev, src=p.get("SourceIp"), sport=p.get("SourcePort"), dst=p.get("DestinationIp"),
                        dport=p.get("DestinationPort"), transport=p.get("Protocol"),
                        allowed=str(p.get("Action") or "").lower() == "allow", action="azure-firewall")
            set_if(ev, "destination.domain", p.get("Fqdn") or None)
            ev["ala"]["category"] = "firewall"
        else:
            if norm_ip(ip):
                set_path(ev, "source.ip", norm_ip(ip))
            claims = as_dict(get(r, "identity.claim") or get(r, "identity.claims"))
            who = (claims.get("upn") or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
                   or get(r, "identity.requester.upn") or r.get("RequesterUpn") or r.get("Identity_claim_upn_s")
                   or claims.get("appid") or r.get("RequesterAppId"))
            set_if(ev, "user.name", as_text(who))
            if get(r, "identity.type") == "Anonymous" or r.get("AuthenticationType") == "Anonymous":
                set_path(ev, "ala.anonymous", True)
            bad = (status or 0) >= 400 or str(r.get("resultType") or r.get("ResultType") or "").lower() in (
                "failed", "failure", "unauthorized", "forbidden")
            read = low in ("storageread",) or re.search(r"(?i)(get|list|read)", str(op)) is not None
            ev["event"].update({"category": ["file"] if service == "storage" else ["configuration"],
                                "type": ["access" if read else "change"], "action": str(op),
                                "outcome": "failure" if bad else "success", "module": "azure",
                                "dataset": f"azure.{service}"})
            set_if(ev, "url.original", as_text(r.get("uri") or r.get("Uri")))
            set_if(ev, "user_agent.original", as_text(p.get("userAgentHeader") or r.get("UserAgentHeader")
                                                      or p.get("clientInfo")))
        ev["ala"]["native"] = _cap_native(r)
        return [ev]


class DefenderParser(Parser):
    """Microsoft Defender XDR / Sentinel alerts (Graph ``alerts_v2``), Defender for Cloud alerts and Entra ID
    Protection risk detections."""

    names = ("ms_defender", "azure_defender", "entra_risk")

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if not isinstance(doc, dict):
            raise ParseError("not a Defender alert")
        if doc.get("riskEventType"):
            return [self._risk(rec, doc)]
        p = doc["properties"] if isinstance(doc.get("properties"), dict) else doc
        title = p.get("alertDisplayName") or p.get("title") or p.get("DisplayName") or p.get("AlertName")
        if not title:
            raise ParseError("not a Defender alert")
        ev = self.make(rec, p.get("createdDateTime") or p.get("timeGeneratedUtc") or p.get("TimeGenerated"), original=doc,
                       raw_event_id=p.get("id") or doc.get("name") or p.get("SystemAlertId"), product="azure",
                       service="defender")
        ev["cloud"] = {"provider": "azure"}
        for e in as_list(p.get("evidence")) or as_list(p.get("entities")):
            if not isinstance(e, dict):
                continue
            kind = str(e.get("@odata.type") or e.get("type") or "").lower()
            if "user" in kind or kind == "account":
                set_if(ev, "user.name", as_text(get(e, "userAccount.userPrincipalName") or get(e, "userAccount.accountName")
                                                or e.get("name")))
            elif "device" in kind or kind == "host":
                set_if(ev, "host.name", as_text(e.get("deviceDnsName") or e.get("hostName")))
            elif kind.endswith("ipevidence") or kind == "ip":
                ip = norm_ip(e.get("ipAddress") or e.get("address"))
                if ip and not get(ev, "source.ip"):
                    set_path(ev, "source.ip", ip)
        if not get(ev, "host.name") and p.get("compromisedEntity"):
            set_if(ev, "host.name", as_text(p["compromisedEntity"]))
        return [finding(ev, source="microsoft-defender", sig_id=p.get("alertType") or p.get("detectorId") or title,
                        name=title, severity=p.get("severity") or p.get("AlertSeverity"),
                        category=p.get("category") or p.get("intent"), native=p,
                        techniques=p.get("mitreTechniques") or p.get("techniques") or p.get("Techniques"))]

    def _risk(self, rec: RawRecord, r: dict) -> Event:
        kind = str(r["riskEventType"])
        pim = kind.lower().endswith(("alertincident", "alertconfiguration"))
        ev = self.make(rec, r.get("activityDateTime") or r.get("detectedDateTime"), original=r, raw_event_id=r.get("id"),
                       product="azure", service="pim" if pim else "riskdetection")
        set_if(ev, "user.name", as_text(r.get("userPrincipalName")))
        ip = norm_ip(r.get("ipAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "source.geo.country_iso_code", get(r, "location.countryOrRegion"))
        ev["event"].update({"category": ["iam"], "type": ["info"], "action": kind, "module": "azure"})
        ev["cloud"] = {"provider": "azure"}
        set_if(ev, "ala.risk_level", as_text(r.get("riskLevel")))
        ev["ala"]["native"] = _cap_native(r)
        return ev


# ------------------------------------------------------------------------- Google Cloud
class GCPLogParser(Parser):
    """Entries of Cloud Logging other than audit logs: VPC flows, firewall, DNS, load balancers."""

    names = ("gcp_log",)

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if not isinstance(r, dict) or "logName" not in r and "jsonPayload" not in r and "httpRequest" not in r:
            raise ParseError("not a Cloud Logging entry")
        name = unquote(str(r.get("logName") or "")).rsplit("/", 1)[-1].lower()
        p, h = as_dict(r.get("jsonPayload")), as_dict(r.get("httpRequest"))
        conn = as_dict(p.get("connection"))
        kind = "firewall" if "disposition" in p else "vpcflow" if conn else "dns" if "queryName" in p else \
            "loadbalancer" if h else (name or "log")[:60]
        ev = self.make(rec, r.get("timestamp") or r.get("receiveTimestamp"), original=r, raw_event_id=r.get("insertId"),
                       product="gcp", service=kind)
        ev["cloud"] = {"provider": "gcp", "project": {"id": get(r, "resource.labels.project_id")}}
        if conn:
            proto = str(conn.get("protocol") or "")
            allowed = str(p.get("disposition") or "ALLOWED").upper() != "DENIED"
            start, end = _seconds(p.get("start_time")), _seconds(p.get("end_time"))
            flow_fields(ev, src=conn.get("src_ip"), sport=conn.get("src_port"), dst=conn.get("dest_ip"),
                        dport=conn.get("dest_port"), transport=proto, bytes_out=p.get("bytes_sent"),
                        pkts_out=p.get("packets_sent"), allowed=allowed,
                        duration_s=end - start if start and end else None,
                        action=f"gcp-{kind}" + ("" if allowed else "-denied"))
            ev["ala"]["category"] = "firewall"
            set_if(ev, "rule.name", get(p, "rule_details.reference"))
            vm = get(p, "instance.vm_name") or get(p, "src_instance.vm_name") or get(p, "dest_instance.vm_name")
            set_if(ev, "cloud.instance.name", as_text(vm))
        elif kind == "dns":
            dns_fields(ev, str(p["queryName"]).rstrip("."), as_text(p.get("queryType")), as_text(p.get("responseCode")),
                       [{"data": x.split("\t")[-1]} for x in str(p.get("rdata") or "").split("\n") if x], client=p.get("sourceIP"),
                       dns_type="answer")
            ev["ala"]["category"] = "dns"
        elif h:
            web_event(ev, client=h.get("remoteIp"), method=h.get("requestMethod"), url=h.get("requestUrl"),
                      status=h.get("status"), agent=h.get("userAgent"), referrer=h.get("referer"),
                      sent=h.get("responseSize"), received=h.get("requestSize"), server=h.get("serverIp"),
                      blocked=get(p, "enforcedSecurityPolicy.outcome") == "DENY")
        else:
            text = as_text(r.get("textPayload")) or as_text(p.get("message"))
            if not text:
                raise SkipRecord()
            ev["message"] = truncate(text, 8192)
            ev["event"].update({"category": ["host"], "type": ["info"], "action": f"gcp-{kind}"[:80]})
        ev["ala"]["native"] = _cap_native({k: v for k, v in r.items() if k != "textPayload"})
        return [ev]


def _seconds(v: Any) -> float | None:
    from ..util.timeutil import parse_time
    try:
        return parse_time(v).timestamp() if v else None
    except ValueError:
        return None


class SCCParser(Parser):
    """Security Command Center findings."""

    names = ("gcp_scc",)

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        f = as_dict(doc.get("finding")) or doc if isinstance(doc, dict) else {}
        if not f.get("category") or not f.get("name"):
            raise ParseError("not a Security Command Center finding")
        ev = self.make(rec, f.get("eventTime") or f.get("createTime"), original=doc,
                       raw_event_id=f"{f['name']}|{f.get('eventTime')}", product="gcp", service="securitycenter")
        ev["cloud"] = {"provider": "gcp", "project": {"id": get(doc, "resource.projectDisplayName")}}
        set_if(ev, "user.name", as_text(get(f, "access.principalEmail")))
        ip = norm_ip(get(f, "access.callerIp"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "cloud.resource.id", as_text(f.get("resourceName")))
        if str(f.get("findingClass") or "") in ("MISCONFIGURATION", "POSTURE_VIOLATION", "SCC_ERROR", "VULNERABILITY"):
            ev["event"].update({"category": ["configuration"], "type": ["info"], "action": "compliance-check",
                                "outcome": "failure"})
            ev["rule"] = {"id": str(f["category"]), "name": str(f["category"])}
            ev["ala"]["native"] = _cap_native(f)
            return [ev]
        return [finding(ev, source="google-scc", sig_id=f["category"], name=f.get("description") and
                        f"{f['category']}: {truncate(str(f['description']), 200)}" or f["category"],
                        severity=f.get("severity"), category=f["category"], native=f, techniques=_scc_mitre(f))]


_SCC_TECH = {"ACTIVE_SCANNING": "T1595", "ACCOUNT_MANIPULATION": "T1098", "ADDITIONAL_CLOUD_CREDENTIALS": "T1098.001",
             "ADDITIONAL_CLOUD_ROLES": "T1098.003", "CLOUD_ACCOUNTS": "T1078.004", "VALID_ACCOUNTS": "T1078",
             "BRUTE_FORCE": "T1110", "RESOURCE_HIJACKING": "T1496", "EXFILTRATION_TO_CLOUD_STORAGE": "T1567.002",
             "EXFILTRATION_OVER_WEB_SERVICE": "T1567", "DATA_DESTRUCTION": "T1485", "ESCAPE_TO_HOST": "T1611",
             "IMPAIR_DEFENSES": "T1685", "DISABLE_OR_MODIFY_CLOUD_LOGS": "T1685.002", "UNSECURED_CREDENTIALS": "T1552",
             "CONTAINER_ADMINISTRATION_COMMAND": "T1609", "DEPLOY_CONTAINER": "T1610", "PROXY": "T1090",
             "DYNAMIC_RESOLUTION": "T1568", "INGRESS_TOOL_TRANSFER": "T1105", "NETWORK_DENIAL_OF_SERVICE": "T1498"}


def _scc_mitre(f: dict) -> str:
    names = as_list(get(f, "mitreAttack.primaryTechniques")) + as_list(get(f, "mitreAttack.additionalTechniques"))
    return " ".join(_SCC_TECH.get(str(n), "") for n in names)


# --------------------------------------------------------------------- Oracle, Alibaba, IBM
class OCIParser(Parser):
    """Oracle Cloud Infrastructure audit events and VCN flow logs, bare or as returned by Logging Search."""

    names = ("oci", "oci_audit", "oci_vcn_flow")

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if isinstance(r, dict) and isinstance(r.get("logContent"), dict):
            r = r["logContent"]
        d = as_dict(r.get("data")) if isinstance(r, dict) else {}
        if not d:
            raise ParseError("not an Oracle Cloud log record")
        if "sourceAddress" in d:
            if d.get("status") in ("NODATA", "SKIPDATA"):
                raise SkipRecord()
            ev = self.make(rec, d.get("startTime") or r.get("time"), original=r, raw_event_id=r.get("id"), product="oci",
                           service="vcnflow", category="firewall")
            start, end = to_float(d.get("startTime")), to_float(d.get("endTime"))
            ok = d.get("action") == "ACCEPT"
            flow_fields(ev, src=d.get("sourceAddress"), sport=d.get("sourcePort"), dst=d.get("destinationAddress"),
                        dport=d.get("destinationPort"), transport=d.get("protocol"), bytes_out=d.get("bytesOut"),
                        pkts_out=d.get("packets"), duration_s=end - start if start and end else None, allowed=ok,
                        action="oci-flow-" + ("accept" if ok else "reject"))
            ev["cloud"] = {"provider": "oci"}
            return [ev]
        name = as_text(d.get("eventName"))
        if not name:
            raise ParseError("not an Oracle Cloud audit event")
        ident = as_dict(d.get("identity"))
        ev = self.make(rec, r.get("eventTime") or r.get("time"), original=r, raw_event_id=r.get("eventId") or r.get("id"),
                       product="oci", service="audit", category="cloud_audit")
        set_if(ev, "user.name", as_text(ident.get("principalName") or ident.get("callerName")))
        set_if(ev, "user.id", as_text(ident.get("principalId")))
        set_if(ev, "ala.cloud_identity", as_text(ident.get("principalId")))
        ip = norm_ip(ident.get("ipAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "user_agent.original", as_text(ident.get("userAgent")))
        code = to_int(get(d, "response.status"))
        svc = as_text(r.get("source")) or str(r.get("type") or "").rsplit(".", 1)[0].rsplit(".", 1)[-1]
        method = str(get(d, "request.action") or "").upper()
        login = name in ("InteractiveLogin", "Login") or svc.lower().endswith("signon")
        failed = (code or 200) >= 400 or bool(get(d, "additionalDetails.message") and "fail" in
                                              str(get(d, "additionalDetails.message")).lower())
        iam = "identity" in svc.lower()
        ev["event"].update({
            "category": ["authentication"] if login else ["iam"] if iam else ["configuration"] if method != "GET" else ["api"],
            "type": ["start"] if login else ["info"] if method == "GET" else ["change"], "action": name, "provider": svc,
            "outcome": "failure" if failed else "success", "module": "oci", "dataset": "oci.audit"})
        ev["cloud"] = {"provider": "oci", "account": {"id": as_text(d.get("compartmentId")),
                                                      "name": as_text(d.get("compartmentName"))}}
        set_if(ev, "cloud.resource.id", as_text(d.get("resourceId")))
        if failed:
            set_if(ev, "error.message", truncate(get(d, "response.message"), 500))
            set_path(ev, "error.code", str(code or "failed"))
        ev["ala"]["native"] = _cap_native(d)
        return [ev]


class AlibabaParser(Parser):
    """Alibaba Cloud ActionTrail events and Security Center alerts."""

    names = ("alibaba", "alibaba_actiontrail", "alibaba_sas")

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if isinstance(r, dict) and r.get("AlarmEventName"):
            return [self._alert(rec, r)]
        if not isinstance(r, dict) or not r.get("eventName") or not (r.get("eventSource") or r.get("serviceName")):
            raise ParseError("not an Alibaba Cloud ActionTrail event")
        ev = self.make(rec, r.get("eventTime"), original=r, raw_event_id=r.get("eventId"), product="alibaba",
                       service="actiontrail", category="cloud_audit")
        uid = as_dict(r.get("userIdentity"))
        root = uid.get("type") == "root-account"
        set_if(ev, "user.name", "root" if root else as_text(uid.get("userName")) or as_text(uid.get("principalId")))
        set_if(ev, "user.id", as_text(uid.get("principalId")))
        set_if(ev, "ala.cloud_identity", ":".join(str(x) for x in (uid.get("accountId"), uid.get("type"),
                                                                   uid.get("userName")) if x) or None)
        ip = norm_ip(r.get("sourceIpAddress"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "user_agent.original", as_text(r.get("userAgent")))
        action, svc, error = as_text(r["eventName"]), as_text(r.get("serviceName") or r.get("eventSource")), r.get("errorCode")
        login = action == "ConsoleSignin"
        write = r.get("eventRW") == "Write"
        ev["event"].update({"category": ["authentication"] if login else ["iam"] if svc in ("Ram", "Sts", "ResourceManager")
                            else ["configuration"] if write else ["api"], "type": ["start"] if login else
                            ["change"] if write else ["info"], "action": action, "provider": svc,
                            "outcome": "failure" if error else "success", "module": "alibaba", "dataset": "alibaba.actiontrail"})
        if error:
            set_path(ev, "error.code", str(error))
            set_if(ev, "error.message", truncate(r.get("errorMessage"), 500))
        mfa = get(uid, "sessionContext.attributes.mfaAuthenticated")
        if login and mfa is not None:
            set_path(ev, "ala.mfa_used", str(mfa).lower() == "true")
        ev["cloud"] = {"provider": "alibaba", "region": r.get("acsRegion"), "account": {"id": as_text(uid.get("accountId"))}}
        ev["ala"]["native"] = _cap_native(r)
        return [ev]

    def _alert(self, rec: RawRecord, r: dict) -> Event:
        ts = to_float(r.get("LastTimeStamp") or r.get("OccurrenceTimeStamp"))
        ev = self.make(rec, ts / 1000 if ts else r.get("LastTime"), original=r, raw_event_id=r.get("Id") or r.get("UniqueInfo"),
                       product="alibaba", service="securitycenter")
        ev["cloud"] = {"provider": "alibaba"}
        set_if(ev, "host.name", as_text(r.get("InstanceName")))
        ip = norm_ip(r.get("IntranetIp") or r.get("InternetIp"))
        if ip:
            set_path(ev, "host.ip", ip)
        return finding(ev, source="alibaba-security-center", sig_id=r["AlarmEventName"],
                       name=r.get("AlarmEventNameDisplay") or r["AlarmEventName"], severity=r.get("Level"),
                       category=r.get("AlarmEventTypeDisplay"), native=r)


class IBMParser(Parser):
    """IBM Cloud activity tracking events (CADF)."""

    names = ("ibm", "ibm_activity")

    def parse(self, rec: RawRecord) -> list[Event]:
        r = rec.json()
        if isinstance(r, dict) and isinstance(r.get("_line"), str) and r["_line"].startswith("{"):
            r = RawRecord(rec.tenant, rec.source_id, rec.source_type, r["_line"]).json()
        ini = as_dict(r.get("initiator")) if isinstance(r, dict) else {}
        action = as_text(r.get("action")) if isinstance(r, dict) else None
        if not action or not ini:
            raise ParseError("not an IBM Cloud activity event")
        ev = self.make(rec, r.get("eventTime"), original=r, raw_event_id=r.get("id") or r.get("correlationId") and
                       f"{r['correlationId']}|{action}", product="ibm", service="activity", category="cloud_audit")
        set_if(ev, "user.name", as_text(ini.get("name")))
        set_if(ev, "user.id", as_text(ini.get("id")))
        set_if(ev, "ala.cloud_identity", as_text(ini.get("id")))
        ip = norm_ip(get(ini, "host.address"))
        if ip:
            set_path(ev, "source.ip", ip)
        set_if(ev, "user_agent.original", as_text(get(ini, "host.agent")))
        svc, _, rest = action.partition(".")
        verb = rest.rsplit(".", 1)[-1]
        login = verb == "login"
        read = verb in ("read", "list", "get", "retrieve")
        bad = str(r.get("outcome") or "").lower() in ("failure", "denied", "failed")
        ev["event"].update({"category": ["authentication"] if login else ["iam"] if svc.startswith("iam") else
                            ["api"] if read else ["configuration"], "type": ["start"] if login else ["info"] if read else
                            ["change"], "action": action, "provider": svc, "outcome": "failure" if bad else "success",
                            "module": "ibm", "dataset": "ibm.activity"})
        if bad:
            set_path(ev, "error.code", str(get(r, "reason.reasonCode") or "failed"))
            set_if(ev, "error.message", truncate(get(r, "reason.reasonForFailure") or r.get("message"), 500))
        ev["cloud"] = {"provider": "ibm"}
        crn = as_text(get(r, "target.id"))
        set_if(ev, "cloud.resource.id", crn)
        m = re.search(r":a/([0-9a-f]{32})", crn or "")
        if m:
            set_path(ev, "cloud.account.id", m[1])
        ev["ala"]["native"] = _cap_native(r)
        return [ev]
