"""Sigma field name resolution against ECS events.

Resolution order: native fields kept by the parser (``winlog.event_data``, ``ala.native``)
first, so community rules written against raw Windows/CloudTrail/Zeek names work; then the
Sigma-to-ECS taxonomy below; then the ECS path itself (for ECS-native rules).
"""
from __future__ import annotations

from typing import Any

from ...cloud.actions import CLOUD_PRODUCTS
from ...schema.event import get

SIGMA_TO_ECS: dict[str, tuple[str, ...]] = {
    "EventID": ("winlog.event_id", "event.code"),
    "EventCode": ("winlog.event_id", "event.code"),
    "Channel": ("winlog.channel",),
    "Provider_Name": ("winlog.provider_name",),
    "Computer": ("host.name",),
    "ComputerName": ("host.name",),
    "Hostname": ("host.name",),
    "Image": ("process.executable",),
    "CommandLine": ("process.command_line",),
    "ParentImage": ("process.parent.executable",),
    "ParentCommandLine": ("process.parent.command_line",),
    "OriginalFileName": ("process.pe.original_file_name",),
    "CurrentDirectory": ("process.working_directory",),
    "ProcessId": ("process.pid",),
    "ParentProcessId": ("process.parent.pid",),
    "User": ("user.name",),
    "LogonId": ("winlog.logon.id",),
    "DestinationIp": ("destination.ip",),
    "DestinationPort": ("destination.port",),
    "DestinationHostname": ("destination.domain",),
    "SourceIp": ("source.ip",),
    "SourcePort": ("source.port",),
    "Protocol": ("network.transport",),
    "QueryName": ("dns.question.name",),
    "query": ("dns.question.name",),
    "record_type": ("dns.question.type",),
    "TargetFilename": ("file.path",),
    "Filename": ("winlog.event_data.Filename", "file.path"),
    "Signature": ("winlog.event_data.Signature", "threat.indicator.description"),
    "TargetObject": ("registry.path",),
    "ScriptBlockText": ("powershell.file.script_block_text",),
    "src_ip": ("source.ip",),
    "dst_ip": ("destination.ip",),
    "src_port": ("source.port",),
    "dst_port": ("destination.port",),
    "c-ip": ("source.ip",),
    "cs-host": ("url.domain",),
    "c-uri": ("url.path",),
    "c-useragent": ("user_agent.original",),
    "gcp.audit.method_name": ("event.action",),
    "gcp.audit.service_name": ("event.provider",),
    "eventName": ("event.action",),
    "eventSource": ("event.provider",),
    "errorCode": ("error.code",),
    "operationName": ("event.action",),
    "verb": ("ala.native.verb",),
    "cs-method": ("http.request.method",),
    "cs-uri": ("url.original",),
    "cs-uri-query": ("url.original",),          # the rules mean everything after the host name
    "cs-uri-stem": ("url.path",),
    "c-uri": ("url.original",),
    "c-uri-query": ("url.query",),
    "c-uri-extension": ("url.extension",),
    "cs-user-agent": ("user_agent.original",),
    "cs-referer": ("http.request.referrer",),
    "cs-username": ("user.name",),
    "cs-content-type": ("http.response.mime_type",),
    "sc-status": ("http.response.status_code",),
    "r-dns": ("url.domain",),
    "answer": ("dns.answers",),
}
SIGMA_TO_ECS["cs-host"] = ("url.domain",)
SIGMA_TO_ECS["c-uri"] = ("url.original",)
# Community rules name the same cloud field in several ways (API, export, Log Analytics column).
CLOUD_FIELDS: dict[str, tuple[str, ...]] = {
    "Status": ("event.outcome",), "ResultType": ("error.code",), "ResultDescription": ("event.reason",),
    "properties.message": ("event.action",), "OperationName": ("event.action",), "OperationNameValue": ("event.action",),
    "ActivityDisplayName": ("event.action",), "ResourceId": ("azure.resource.id",),
    "Location": ("source.geo.country_iso_code",), "ApplicationId": ("azure.signinlogs.app_id",),
}
CLOUD_PREFIXES = ("data.protoPayload.", "protoPayload.", "properties.")


def resolve(ev: dict[str, Any], field: str) -> Any:
    data = get(ev, "winlog.event_data")
    if data and field in data:
        return data[field]
    native = get(ev, "ala.native")
    if native is not None:
        v = get(native, field)
        if v is not None:
            return v
    for path in SIGMA_TO_ECS.get(field, ()):
        v = get(ev, path)
        if v is not None:
            return v
    if "." in field or field in ev:
        v = get(ev, field)
        if v is not None:
            return v
    if native is not None and get(ev, "ala.product") in CLOUD_PRODUCTS:
        return _cloud_value(ev, native, field)
    return None


def _cloud_value(ev: dict[str, Any], native: Any, field: str) -> Any:
    for path in CLOUD_FIELDS.get(field, ()):
        v = get(ev, path)
        if v is not None:
            return v
    for prefix in ("", *CLOUD_PREFIXES):
        if field.startswith(prefix):
            v = _loose(native, field[len(prefix):].split("."))
            if v is not None:
                return v
    return None


def _loose(doc: Any, parts: list[str]) -> Any:
    """Lookup that ignores upper/lower case and looks into every element of a list (``target.displayName``)."""
    if not parts:
        return doc
    if isinstance(doc, list):
        found = [v for v in (_loose(x, parts) for x in doc[:50]) if v is not None]
        flat = [y for v in found for y in (v if isinstance(v, list) else [v])]
        return flat or None
    if not isinstance(doc, dict):
        return None
    if parts[0] in doc:
        return _loose(doc[parts[0]], parts[1:])
    low = parts[0].lower()
    return next((_loose(v, parts[1:]) for k, v in doc.items() if isinstance(k, str) and k.lower() == low), None)


def readable(value: Any) -> str:
    """Nested data as one line of text, for rules that search inside a whole object. Like JSON, but texts keep their
    backslashes and quotes as they are."""
    if isinstance(value, dict):
        return "{" + ",".join(f'"{k}":{readable(v)}' for k, v in value.items()) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(readable(v) for v in value) + "]"
    if isinstance(value, str):
        return f'"{value}"'
    return "null" if value is None else str(value).lower() if isinstance(value, bool) else str(value)


KEYWORD_FIELDS = ("message", "event.original", "process.command_line", "powershell.file.script_block_text")


def keyword_text(ev: dict[str, Any]) -> list[str]:
    out = []
    for f in KEYWORD_FIELDS:
        v = get(ev, f)
        if isinstance(v, str) and v:
            out.append(v)
    return out
