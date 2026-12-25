"""Recognises which cloud service wrote a record.

Log buckets, CloudWatch groups, Event Hubs, Pub/Sub topics and Kafka topics often carry the logs of many services
mixed together. ``guess_type`` names the source type from the shape of one record; ``CloudAutoParser`` (source types
``cloud`` and ``cloud_auto``) hands every record to the matching parser, so one feed of mixed cloud logs needs no
configuration.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from ..schema.event import Event
from ..util.jsonutil import safe_loads
from .base import ParseError, Parser, RawRecord, SkipRecord, as_dict, as_text

_EVENTBRIDGE = {"aws.guardduty": "aws_guardduty", "aws.securityhub": "aws_securityhub"}
_AZURE_IDENTITY = {"signinlogs", "noninteractiveusersigninlogs", "serviceprincipalsigninlogs",
                   "managedidentitysigninlogs", "auditlogs"}
_AZURE_ACTIVITY = {"administrative", "servicehealth", "autoscale", "policy", "recommendation"}
_VPC_HEADER = re.compile(r"^(?:[a-z]+(?:-[a-z]+)* )+[a-z]+(?:-[a-z]+)*$")
_VPC = re.compile(r"^\d+ \d{12} (?:eni-\w+|-) \S+ \S+ \S+ \S+ \S+ \S+ \S+ \d+ \d+ (?:ACCEPT|REJECT|-) (?:OK|NODATA|SKIPDATA)\b")
_ALB = re.compile(r"^(?:https?|h2|grpcs|wss?) \d{4}-\d\d-\d\dT\S+Z app/")
_ELB = re.compile(r"^\d{4}-\d\d-\d\dT\S+Z \S+ [\d.]+:\d+ ")
_S3 = re.compile(r"^[0-9a-f]{64} \S+ \[\d\d/\w{3}/\d{4}:")
_DIRECTIVE = re.compile(r"\s*#(?:Version|Software|Date|Start-Date|End-Date|Remark|Fields):", re.I)
_CLF = re.compile(r'^\S+ \S+ .{1,200}?\[\d\d/\w{3}/\d{4}:[^\]]+\] "')
_SYSLOG = re.compile(r"^(?:<\d{1,3}>|\w{3} [ \d]\d \d\d:\d\d:\d\d |\d{4}-\d\d-\d\dT\S+ \S+ [\w./-]+(?:\[\d+\])?: )")


def _guess_dict(d: dict[str, Any]) -> str | None:
    src = str(d.get("eventSource") or "")
    if d.get("eventName") and ("acsRegion" in d or src.endswith((".aliyuncs.com", ".aliyun.com"))):
        return "alibaba"
    if d.get("AlarmEventName"):
        return "alibaba"
    if d.get("eventName") and src and "awsRegion" in d:
        return "aws_cloudtrail"
    if isinstance(d.get("Records"), list) and d["Records"]:
        return _guess_dict(as_dict(d["Records"][0]))
    if "detail-type" in d and isinstance(d.get("detail"), dict):
        return _EVENTBRIDGE.get(str(d.get("source"))) or ("aws_cloudtrail" if d["detail"].get("eventName") else None)
    if "AwsAccountId" in d and "ProductArn" in d:
        return "aws_securityhub"
    if {"schemaVersion", "accountId", "type", "service"} <= set(d) and ":" in str(d.get("type")):
        return "aws_guardduty"
    if "webaclId" in d and "httpRequest" in d:
        return "aws_waf"
    if "query_name" in d and "vpc_id" in d:
        return "aws_route53_resolver"
    if "auditID" in d and "objectRef" in d or str(d.get("apiVersion") or "").startswith("audit.k8s.io"):
        return "k8s_audit"
    if "logName" in d and ("insertId" in d or "resource" in d):
        pp = as_dict(d.get("protoPayload"))
        if str(pp.get("serviceName") or "") in ("login.googleapis.com", "admin.googleapis.com", "cloudidentity.googleapis.com"):
            return "google_workspace"
        return "gcp_audit" if pp.get("methodName") else "gcp_log"
    finding = as_dict(d.get("finding"))
    if "/findings/" in str(finding.get("name") or d.get("name") or "") and "category" in (finding or d):
        return "gcp_scc"
    if str(d.get("kind") or "") == "admin#reports#activity" or "applicationName" in as_dict(d.get("id")):
        return "google_workspace"
    if isinstance(d.get("records"), list) and d["records"]:
        return _guess_dict(as_dict(d["records"][0]))
    cat = (as_text(d.get("category")) or as_text(d.get("Category")) or "").lower()
    if cat in _AZURE_IDENTITY or "activityDisplayName" in d or {"userPrincipalName", "appDisplayName"} <= set(d) and (
            "status" in d):
        return "azure"
    if d.get("riskEventType") or cat in ("userriskevents", "riskyusers"):
        return "entra_risk"
    if cat in ("networksecuritygroupflowevent", "flowlogflowevent"):
        return "azure_nsg_flow"
    if "eventDataId" in d or cat in _AZURE_ACTIVITY and ("operationName" in d or "OperationNameValue" in d):
        return "azure_activity"
    if "alertDisplayName" in as_dict(d.get("properties")) or "@odata.type" in d and "alert" in str(d["@odata.type"]) or (
            {"serviceSource", "title", "severity"} <= set(d)):
        return "ms_defender"
    if cat and any(isinstance(d.get(k), str) for k in ("resourceId", "ResourceId", "_ResourceId")):
        return "azure_resource"
    if "Workload" in d and "Operation" in d:
        return "m365"
    data = as_dict(d.get("data")) or as_dict(as_dict(d.get("logContent")).get("data"))
    if str(d.get("eventType") or d.get("type") or as_dict(d.get("logContent")).get("type") or "").startswith("com.oraclecloud."):
        return "oci" if data else None
    if "compartmentId" in data and "eventName" in data:
        return "oci"
    if "initiator" in d and "action" in d and ("target" in d or "observer" in d):
        return "ibm"
    if "uuid" in d and "published" in d and "actor" in d:
        return "okta"
    if "_document_id" in d or "@timestamp" in d and isinstance(d.get("action"), str) and ("org" in d or "business" in d):
        return "github"
    return None


def _guess_text(line: str) -> str | None:
    head = line[:2000]
    if _VPC.match(head) or head.startswith(("version ", "account-id ")) and _VPC_HEADER.match(head.strip()):
        return "aws_vpcflow"
    if _ALB.match(head) or _ELB.match(head):
        return "aws_alb"
    if _S3.match(head):
        return "aws_s3_access"
    if head.startswith("#") and "x-edge-" in head:
        return "aws_cloudfront"
    if head.startswith("#") and "Fields:" in head or _CLF.match(head):
        return "web_access"
    if _SYSLOG.match(head):
        return "syslog"
    return None


def unwrap(doc: Any) -> Any:
    """The log inside a delivery envelope: Pub/Sub push and pull, and IBM's exported line."""
    if isinstance(doc, dict) and isinstance(doc.get("message"), dict) and isinstance(doc["message"].get("data"), str):
        try:
            return safe_loads(base64.b64decode(doc["message"]["data"], validate=True).decode("utf-8", "replace"))
        except (ValueError, binascii.Error) as exc:
            raise ParseError("unreadable Pub/Sub message") from exc
    if isinstance(doc, dict) and isinstance(doc.get("_line"), str) and doc["_line"].startswith("{"):
        try:
            return safe_loads(doc["_line"])
        except ValueError:
            return doc
    return doc


def guess_type(payload: Any) -> str | None:
    """The source type of one record (an object, or a line of text that may hold JSON), or None."""
    if isinstance(payload, dict):
        return _guess_dict(payload)
    if isinstance(payload, list):
        return _guess_dict(as_dict(payload[0])) if payload else None
    text = str(payload or "").lstrip("\ufeff \t")
    if text.startswith(("{", "[")):
        try:
            return guess_type(unwrap(safe_loads(text)))
        except (ValueError, ParseError):
            return None
    return _guess_text(text)


class CloudAutoParser(Parser):
    """Mixed cloud logs: every record goes to the parser of the service that wrote it."""

    names = ("cloud", "cloud_auto")

    def __init__(self) -> None:
        self._parsers: dict[str, Parser] = {}
        self._last_text: str | None = None                 # W3C and VPC files name their columns only once

    def parse(self, rec: RawRecord) -> list[Event]:
        from . import create_parser
        payload = rec.payload
        if isinstance(payload, (bytes, bytearray)):
            payload = bytes(payload).decode("utf-8", "replace")
        if isinstance(payload, str) and payload.lstrip()[:1] in ("{", "["):
            payload = rec.json()
        payload = unwrap(payload)
        kind = guess_type(payload)
        if isinstance(payload, str):
            if kind is None and self._last_text in ("aws_cloudfront", "aws_vpcflow", "web_access"):
                kind = self._last_text
            self._last_text = kind
            if kind is None and _DIRECTIVE.match(payload):
                raise SkipRecord()                          # the other header lines of a W3C file
        if kind is None:
            raise ParseError("not a cloud log that ALA knows; name the source type of this source")
        parser = self._parsers.get(kind)
        if parser is None:
            parser = self._parsers[kind] = create_parser(kind)
        out = parser.parse(RawRecord(rec.tenant, rec.source_id, kind, payload, rec.received_at, rec.raw_event_id, rec.meta))
        if not out:
            raise SkipRecord()
        return out
