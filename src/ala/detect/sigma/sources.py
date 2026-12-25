"""Where each SIEM keeps the logs a Sigma rule talks about, and what it calls their fields.

A converted rule is only right when it searches the right logs under the right field names, so nothing here is
guessed: a log source or a field that is not listed makes the rule "not convertible" with a reason. Names follow the
vendors' own collectors: Splunk's add-ons, Elastic's integrations (ECS) and Wazuh's built-in decoders and rules.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .fields import SIGMA_TO_ECS


class NotConvertible(ValueError):
    """The rule cannot be expressed in that SIEM without changing what it detects. The message says why."""


ONLY_ALA = "it uses values that only ALA works out from the logs; ALA applies the rule itself and sends the alert"

# Sysmon event numbers behind the Sigma categories
SYSMON: dict[str, tuple[int, ...]] = {
    "process_creation": (1,), "file_change": (2,), "network_connection": (3,), "sysmon_status": (4, 16),
    "process_termination": (5,), "driver_load": (6,), "image_load": (7,), "create_remote_thread": (8,),
    "raw_access_thread": (9,), "process_access": (10,), "file_event": (11,), "registry_add": (12,),
    "registry_delete": (12,), "registry_set": (13,), "registry_rename": (14,), "registry_event": (12, 13, 14),
    "create_stream_hash": (15,), "pipe_created": (17, 18), "wmi_event": (19, 20, 21), "dns_query": (22,),
    "file_delete": (23, 26), "clipboard_capture": (24,), "process_tampering": (25,), "file_block_executable": (27,),
    "file_block_shredding": (28,), "file_executable_detected": (29,), "sysmon_error": (255,)}
# Wazuh's base rule for each Sysmon event (ruleset/rules/0595-win-sysmon_rules.xml)
WAZUH_SYSMON = {**{n: 61602 + n for n in range(1, 16)}, **{n: 61644 + n - 16 for n in range(16, 26)}}

_OP = "Microsoft-Windows-"
CHANNELS: dict[str, tuple[str, ...]] = {
    "security": ("Security",), "system": ("System",), "application": ("Application",),
    "sysmon": (_OP + "Sysmon/Operational",), "powershell": (_OP + "PowerShell/Operational",),
    "powershell-classic": ("Windows PowerShell",), "taskscheduler": (_OP + "TaskScheduler/Operational",),
    "windefend": (_OP + "Windows Defender/Operational",),
    "firewall-as": (_OP + "Windows Firewall With Advanced Security/Firewall",),
    "bits-client": (_OP + "Bits-Client/Operational",), "dns-client": (_OP + "DNS Client Events/Operational",),
    "dns-server": ("DNS Server",), "codeintegrity-operational": (_OP + "CodeIntegrity/Operational",),
    "appxdeployment-server": (_OP + "AppXDeploymentServer/Operational",),
    "msexchange-management": ("MSExchange Management",), "ntlm": (_OP + "NTLM/Operational",),
    "applocker": tuple(_OP + "AppLocker/" + x for x in ("MSI and Script", "EXE and DLL", "Packaged app-Deployment",
                                                         "Packaged app-Execution")),
    "wmi": (_OP + "WMI-Activity/Operational",), "printservice-admin": (_OP + "PrintService/Admin",),
    "printservice-operational": (_OP + "PrintService/Operational",),
    "smbclient-security": (_OP + "SmbClient/Security",), "smbclient-connectivity": (_OP + "SmbClient/Connectivity",),
    "smbserver-connectivity": (_OP + "SMBServer/Connectivity",),
    "terminalservices-localsessionmanager": (_OP + "TerminalServices-LocalSessionManager/Operational",),
    "openssh": ("OpenSSH/Operational",), "shell-core": (_OP + "Shell-Core/Operational",),
    "iis-configuration": (_OP + "IIS-Configuration/Operational",),
    "security-mitigations": (_OP + "Security-Mitigations/Kernel Mode", _OP + "Security-Mitigations/User Mode"),
}
PS_EVENTS = {"ps_script": ("powershell", 4104), "ps_module": ("powershell", 4103),
             "ps_classic_start": ("powershell-classic", 400), "ps_classic_provider_start": ("powershell-classic", 600)}

# products offered as choices, with the name people know them by
PRODUCTS: dict[str, str] = {
    "windows": "Windows", "linux": "Linux", "macos": "macOS", "aws": "Amazon Web Services", "azure": "Azure and Entra ID",
    "gcp": "Google Cloud", "m365": "Microsoft 365", "okta": "Okta", "github": "GitHub", "kubernetes": "Kubernetes",
    "web": "Web servers and proxies"}


def product_of(rule: Any) -> str:
    """The choice a rule belongs to; "" for one that no SIEM mapping exists for."""
    p = str(rule.logsource.get("product") or "").lower()
    c = str(rule.logsource.get("category") or "").lower()
    if p in PRODUCTS:
        return p
    if not p and c in ("webserver", "proxy"):
        return "web"
    if not p and c in SYSMON:
        return "windows"             # written for any system; Sysmon is where these logs come from
    return ""


@dataclass(frozen=True)
class Source:
    """The part of a query that picks the logs. ``any_of`` is a list of alternatives, each a list of
    (field, values): the logs are those where one alternative holds completely."""
    any_of: tuple[tuple[tuple[str, tuple[str, ...]], ...], ...] = ()
    index: str = ""                      # Elastic / OpenSearch index pattern
    parents: tuple[int, ...] = ()        # Wazuh parent rules
    terms: str = ""                      # Splunk search terms, used as they are
    fields: Any = field(default=None, compare=False)   # callable: Sigma field name -> name in this SIEM


def _ls(rule: Any) -> tuple[str, str, str]:
    g = rule.logsource.get
    return str(g("product") or "").lower(), str(g("category") or "").lower(), str(g("service") or "").lower()


def _unknown(rule: Any, siem: str) -> NotConvertible:
    p, c, s = _ls(rule)
    if c == "cloud_audit":                         # one rule for every cloud: only ALA brings them into one form
        return NotConvertible(ONLY_ALA)
    what = " / ".join(x for x in (p, c, s) if x) or "unnamed"
    return NotConvertible(f"{siem} has no standard place for these logs ({what})")


# names ALA and Elastic use; in the vendors' own logs they do not exist
_ECS = re.compile(r"(?:event|user|source|destination|process|file|url|http|dns|winlog|aws|azure|gcp|cloud|network|host|related|"
                  r"error|registry|user_agent)\.")


def _field_from(table: dict[str, str], siem: str, *, raw: bool = False, prefixes: tuple[str, ...] = ()) -> Any:
    def f(name: str) -> str:
        if name.startswith("ala."):
            raise NotConvertible(ONLY_ALA)
        if name in table and table[name]:
            return table[name]
        if raw and (name in table or _ECS.match(name)):
            raise NotConvertible(f"{siem} has no known field for {name!r} in these logs")
        for p in prefixes:
            if name.startswith(p) and name[len(p):] in table:
                return table[name[len(p):]]
        if raw and re.fullmatch(r"[A-Za-z0-9_.{}-]+", name):
            return name
        raise NotConvertible(f"{siem} has no known field for {name!r} in these logs")
    return f


def windows_scope(rule: Any) -> tuple[list[str], list[int]]:
    """(channels, event numbers) for a Windows rule."""
    _, c, s = _ls(rule)
    if c in PS_EVENTS:
        svc, eid = PS_EVENTS[c]
        return list(CHANNELS[svc]), [eid]
    if c in SYSMON:
        return list(CHANNELS["sysmon"]), list(SYSMON[c])
    if not c and s in CHANNELS:
        return list(CHANNELS[s]), []
    if not c and not s:
        return [], []
    raise NotConvertible(f"these Windows logs ({c or s}) are not in the event log channels that SIEMs collect")


# -------------------------------------------------------------------------------------------------------- Splunk
_SPLUNK_CLOUD: dict[tuple[str, str], tuple[str, Any]] = {
    ("aws", "cloudtrail"): ('sourcetype="aws:cloudtrail"', _field_from({
        "event.action": "eventName", "event.provider": "eventSource", "status": ""}, "Splunk", raw=True)),
    ("gcp", "gcp.audit"): ('sourcetype="google:gcp:pubsub:message"', _field_from({
        "gcp.audit.method_name": "data.protoPayload.methodName", "gcp.audit.service_name": "data.protoPayload.serviceName",
        **{f"{p}protoPayload.{k}": f"data.protoPayload.{v}" for p in ("", "data.") for k, v in (
            ("methodName", "methodName"), ("serviceName", "serviceName"), ("Servicename", "serviceName"),
            ("authorizationInfo.permission", "authorizationInfo{}.permission"),
            ("authorizationInfo.granted", "authorizationInfo{}.granted"),
            ("metadata.event.eventName", "metadata.event{}.eventName"))},
        "data.protoPayload.logName": "data.logName", "data.protoPayload.resource.type": "data.resource.type"}, "Splunk")),
    ("azure", "activitylogs"): ('sourcetype="mscs:azure:audit"', _field_from({
        "operationName": "operationName.value", "OperationNameValue": "operationName.value",
        "properties.message": "operationName.value", "ResourceProviderValue": "resourceProviderName.value",
        "CategoryValue": "category.value", "ResourceId": "resourceId"}, "Splunk")),
    ("azure", "auditlogs"): ('sourcetype="azure:monitor:aad" category="AuditLogs"', _field_from({
        "operationName": "operationName", "OperationName": "operationName", "properties.message": "operationName",
        "ActivityDisplayName": "operationName", "Category": "properties.category",
        "LoggedByService": "properties.loggedByService"}, "Splunk")),
    ("azure", "signinlogs"): ('sourcetype="azure:monitor:aad" category="*SignInLogs"', _field_from({
        "ResultType": "resultType", "ResultDescription": "resultDescription", "userAgent": "properties.userAgent",
        "ResourceDisplayName": "properties.resourceDisplayName", "AppId": "properties.appId",
        "AuthenticationRequirement": "properties.authenticationRequirement",
        "conditionalAccessStatus": "properties.conditionalAccessStatus"}, "Splunk")),
    ("azure", "riskdetection"): ('sourcetype="azure:monitor:aad" category="UserRiskEvents"', _field_from({
        "riskEventType": "properties.riskEventType"}, "Splunk")),
    ("m365", "audit"): ('sourcetype="o365:management:activity"', _field_from({}, "Splunk", raw=True)),
    ("okta", "okta"): ('sourcetype="OktaIM2:log"', _field_from({"target.displayName": "target{}.displayName"}, "Splunk",
                                                               raw=True)),
    ("github", "audit"): ('sourcetype="github:enterprise:audit"', _field_from({"action": "action"}, "Splunk", raw=True)),
    ("kubernetes", "audit"): ('sourcetype="kube:apiserver:audit"', _field_from({
        "apiGroup": "objectRef.apiGroup", "user.username": "user.username"}, "Splunk", raw=True)),
    ("web", ""): ("tag=web", _field_from({
        "cs-method": "http_method", "cs-uri": "url", "c-uri": "url", "cs-uri-query": "url", "c-uri-query": "uri_query",
        "cs-uri-stem": "uri_path", "cs-host": "dest", "r-dns": "dest", "c-useragent": "http_user_agent",
        "cs-user-agent": "http_user_agent", "sc-status": "status", "c-ip": "src", "cs-referer": "http_referrer",
        "cs-username": "user"}, "Splunk")),
}


def _q(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def splunk_source(rule: Any) -> Source:
    p, c, s = product_of(rule), *_ls(rule)[1:]
    if p == "windows":
        names = _field_from({"EventID": "EventCode", "Channel": "", "Computer": "host", "ComputerName": "host"},
                            "Splunk", raw=True)          # Splunk has the channel inside the name of the source
        channels, ids = windows_scope(rule)
        parts = ["(" + " OR ".join(f'source={_q(kind + ch)}' for ch in channels
                                   for kind in ("WinEventLog:", "XmlWinEventLog:")) + ")"] if channels else \
                ['source="*WinEventLog:*"']
        if ids:
            parts.append("(" + " OR ".join(f"EventCode={i}" for i in ids) + ")")
        return Source(terms=" ".join(parts), fields=names)
    if p == "linux" and c in ("process_creation", "file_event", "network_connection"):
        return Source(terms=f'sourcetype="sysmon:linux" EventCode={SYSMON[c][0]}',
                      fields=_field_from({"EventID": "EventCode"}, "Splunk", raw=True))
    if p == "linux" and s == "auditd":
        return Source(terms='sourcetype="linux:audit"', fields=_field_from({}, "Splunk", raw=True))
    key = ("web", "") if p == "web" else (p, s or "audit")
    if key in _SPLUNK_CLOUD:
        terms, names = _SPLUNK_CLOUD[key]
        return Source(terms=terms, fields=names)
    raise _unknown(rule, "Splunk")


# ----------------------------------------------------------------------------------------- Elastic and OpenSearch
WINDOWS_INDEX = "winlogbeat-*,logs-windows.*,logs-system.security-*,logs-system.system-*,logs-system.application-*"
_ECS_WINDOWS = {
    "EventID": "event.code", "Channel": "winlog.channel", "Provider_Name": "winlog.provider_name",
    "Computer": "winlog.computer_name", "ComputerName": "winlog.computer_name", "ImageLoaded": "file.path",
    "TargetObject": "registry.path", "Details": "registry.data.strings", "PipeName": "file.name",
    "SourceImage": "process.executable", "Signed": "file.code_signature.signed",
    "SignatureStatus": "file.code_signature.status", "QueryName": "dns.question.name", "Image": "process.executable",
    "CommandLine": "process.command_line", "ParentImage": "process.parent.executable", "Protocol": "network.transport",
    "ParentCommandLine": "process.parent.command_line", "CurrentDirectory": "process.working_directory",
    "ProcessId": "process.pid", "ParentProcessId": "process.parent.pid", "User": "user.name",
    "TargetFilename": "file.path", "DestinationIp": "destination.ip", "DestinationPort": "destination.port",
    "DestinationHostname": "destination.domain", "SourceIp": "source.ip", "SourcePort": "source.port",
    "IpAddress": "source.ip", "WorkstationName": "source.domain"}
_PE = {"OriginalFileName": "original_file_name", "Description": "description", "Product": "product",
       "Company": "company", "FileVersion": "file_version"}
_ECS_CLOUD: dict[tuple[str, str], tuple[str, dict[str, str], str]] = {
    ("aws", "cloudtrail"): ("logs-aws.cloudtrail-*,filebeat-*", {
        "eventName": "event.action", "eventSource": "event.provider", "errorCode": "aws.cloudtrail.error_code",
        "errorMessage": "aws.cloudtrail.error_message", "userAgent": "user_agent.original",
        "userIdentity.arn": "aws.cloudtrail.user_identity.arn", "userIdentity.type": "aws.cloudtrail.user_identity.type",
        "sourceIPAddress": "source.address", "eventType": "aws.cloudtrail.event_type", "awsRegion": "cloud.region",
        "recipientAccountId": "cloud.account.id", "aws.cloudtrail.request_parameters": "aws.cloudtrail.request_parameters",
        "event.outcome": "event.outcome"}, "aws.cloudtrail"),
    ("gcp", "gcp.audit"): ("logs-gcp.audit-*,filebeat-*", {
        "gcp.audit.method_name": "event.action", "gcp.audit.service_name": "service.name",
        "protoPayload.methodName": "event.action", "protoPayload.serviceName": "service.name",
        "protoPayload.Servicename": "service.name", "event.outcome": "event.outcome"}, "gcp.audit"),
    ("azure", "activitylogs"): ("logs-azure.activitylogs-*,filebeat-*", {
        **dict.fromkeys(("operationName", "OperationNameValue", "properties.message"),
                        "azure.activitylogs.operation_name"), "event.outcome": "event.outcome"}, "azure.activitylogs"),
    ("azure", "auditlogs"): ("logs-azure.auditlogs-*,filebeat-*", {
        **dict.fromkeys(("operationName", "OperationName", "properties.message", "ActivityDisplayName"),
                        "azure.auditlogs.operation_name"), "Category": "azure.auditlogs.properties.category",
        "Status": "event.outcome", "event.outcome": "event.outcome"}, "azure.auditlogs"),
    ("azure", "signinlogs"): ("logs-azure.signinlogs-*,filebeat-*", {
        "ResultType": "azure.signinlogs.result_type", "ResultDescription": "azure.signinlogs.result_description",
        "ResourceDisplayName": "azure.signinlogs.properties.resource_display_name",
        "AuthenticationRequirement": "azure.signinlogs.properties.authentication_requirement",
        "conditionalAccessStatus": "azure.signinlogs.properties.conditional_access_status",
        "userAgent": "user_agent.original", "Status": "event.outcome", "event.outcome": "event.outcome"},
        "azure.signinlogs"),
    ("azure", "riskdetection"): ("logs-azure.identity_protection-*", {
        "riskEventType": "azure.identityprotection.properties.risk_event_type"}, "azure.identity_protection"),
    ("m365", "audit"): ("logs-o365.audit-*,filebeat-*", {
        "Operation": "event.action", "Workload": "event.provider", "ObjectId": "o365.audit.ObjectId",
        "ApplicationId": "o365.audit.ApplicationId", "ResultStatus": "o365.audit.ResultStatus",
        "event.outcome": "event.outcome"}, "o365.audit"),
    ("m365", "threat_management"): ("logs-o365.audit-*,filebeat-*", {
        "eventSource": "event.provider", "eventName": "event.action", "status": "event.outcome"}, "o365.audit"),
    ("okta", "okta"): ("logs-okta.system-*,filebeat-*", {
        "eventType": "event.action", "outcome.result": "okta.outcome.result", "outcome.reason": "okta.outcome.reason",
        "displayMessage": "okta.display_message", "actor.alternateId": "okta.actor.alternate_id",
        "debugContext.debugData.requestUri": "okta.debug_context.debug_data.request_uri"}, "okta.system"),
    ("github", "audit"): ("logs-github.audit-*", {"action": "event.action"}, "github.audit"),
    ("kubernetes", "audit"): ("logs-kubernetes.audit_logs-*", {
        "verb": "kubernetes.audit.verb", "objectRef.resource": "kubernetes.audit.objectRef.resource",
        "objectRef.apiGroup": "kubernetes.audit.objectRef.apiGroup", "apiGroup": "kubernetes.audit.objectRef.apiGroup",
        "objectRef.subresource": "kubernetes.audit.objectRef.subresource",
        "objectRef.namespace": "kubernetes.audit.objectRef.namespace", "requestURI": "kubernetes.audit.requestURI",
        "userAgent": "kubernetes.audit.userAgent",
        "responseStatus.code": "kubernetes.audit.responseStatus.code"}, "kubernetes.audit_logs"),
}
_ECS_WEB = {k: v[0] for k, v in SIGMA_TO_ECS.items()
            if k.startswith(("cs-", "c-", "sc-", "r-dns")) and v[0].startswith(("url.", "http.", "user", "source."))}
# fields that are not stored as plain text, so that patterns cannot be used on them
NUMERIC = frozenset({"process.pid", "process.parent.pid", "destination.port", "source.port", "http.request.bytes",
                     "http.response.status_code", "kubernetes.audit.responseStatus.code"})
IPS = frozenset({"source.ip", "destination.ip"})
BOOLS = frozenset({"file.code_signature.signed"})
FULL_TEXT = frozenset({"powershell.file.script_block_text", "message"})


def ecs_source(rule: Any, siem: str = "Elastic") -> Source:
    p, c, s = product_of(rule), *_ls(rule)[1:]
    if p == "windows":
        channels, ids = windows_scope(rule)
        if c in PS_EVENTS:
            raise NotConvertible(f"{siem} stores PowerShell text word by word, where exact patterns cannot be searched")
        table = {**_ECS_WINDOWS, **{k: f"{'file' if c in ('image_load', 'driver_load') else 'process'}.pe.{v}"
                                    for k, v in _PE.items()}}

        def names(name: str) -> str:
            if name.startswith("ala."):
                raise NotConvertible(ONLY_ALA)
            return table.get(name) or (name if "." in name else f"winlog.event_data.{name}")
        if c == "process_creation":
            scope = ((("event.category", ("process",)), ("event.type", ("start",)), ("host.os.type", ("windows",))),
                     (("winlog.channel", tuple(channels)), ("event.code", ("1",))))
            if not rule.logsource.get("product"):
                scope = ((("event.category", ("process",)), ("event.type", ("start",))),)
        else:
            one = []
            if channels:
                one.append(("winlog.channel", tuple(channels)))
            if ids:
                one.append(("event.code", tuple(str(i) for i in ids)))
            scope = (tuple(one),) if one else ()
        return Source(any_of=scope, index=WINDOWS_INDEX + (",logs-endpoint.events.process-*" if c == "process_creation"
                                                           else ""), fields=names)
    if p in ("linux", "macos") and c in ("process_creation", "file_event", "network_connection"):
        cat, start = {"process_creation": ("process", ("start",)), "file_event": ("file", ("creation",)),
                      "network_connection": ("network", ())}[c]
        one = [("event.category", (cat,)), ("host.os.type", (p,))] + ([("event.type", start)] if start else [])
        table = {k: v[0] for k, v in SIGMA_TO_ECS.items() if k not in ("EventID", "EventCode", "query")}
        return Source(any_of=(tuple(one),), index="logs-endpoint.events.*,auditbeat-*",
                      fields=_field_from(table, siem))
    if p == "web":
        return Source(any_of=((("event.category", ("web", "network")),),), index="logs-*,filebeat-*,packetbeat-*",
                      fields=_field_from(_ECS_WEB, siem))
    key = (p, s or "audit")
    if key in _ECS_CLOUD:
        index, table, dataset = _ECS_CLOUD[key]
        return Source(any_of=((("event.dataset", (dataset,)),),), index=index,
                      fields=_field_from(table, siem, prefixes=("data.",)))
    raise _unknown(rule, siem)


# --------------------------------------------------------------------------------------------------------- Wazuh
_WAZUH_SYSTEM = {"EventID": "win.system.eventID", "Channel": "win.system.channel", "Computer": "win.system.computer",
                 "ComputerName": "win.system.computer", "Provider_Name": "win.system.providerName"}
_WAZUH_CHANNEL_SIDS = {"security": 60001, "system": 60002, "application": 60003, "sysmon": 60004, "windefend": 60005}


def _prefixed(prefix: str, table: dict[str, str] | None = None, known: dict[str, str] | None = None) -> Any:
    def f(name: str) -> str:
        if name.startswith("ala."):
            raise NotConvertible(ONLY_ALA)
        if (known is not None and name not in known) or (_ECS.match(name) and name not in (known or table or {})):
            raise NotConvertible(f"Wazuh has no known field for {name!r} in these logs")
        name = (known or table or {}).get(name, name)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
            raise NotConvertible(f"Wazuh cannot name the field {name!r}")
        return prefix + name
    return f


_GCP = {"gcp.audit.method_name": "protoPayload.methodName", "gcp.audit.service_name": "protoPayload.serviceName",
        **{f"{p}protoPayload.{k}": f"protoPayload.{v}" for p in ("", "data.") for k, v in (
            ("methodName", "methodName"), ("serviceName", "serviceName"), ("Servicename", "serviceName"))},
        "data.protoPayload.resource.type": "resource.type", "data.protoPayload.logName": "logName"}
_WAZUH_CLOUD: dict[tuple[str, str], tuple[int, tuple[tuple[str, str], ...], Any]] = {
    # 80200 rather than 80202: that one only knows the API calls in Wazuh's own list
    ("aws", "cloudtrail"): (80200, (("aws.source", "cloudtrail"),), _prefixed("aws.", {"event.action": "eventName", "event.provider": "eventSource"})),
    ("gcp", "gcp.audit"): (65000, (), _prefixed("gcp.", known=_GCP)),
    ("m365", "audit"): (91531, (), _prefixed("office365.")),
    ("github", "audit"): (91100, (), _prefixed("github.")),
    ("azure", "activitylogs"): (87801, (), _prefixed("", known={
        "operationName": "OperationNameValue", "OperationNameValue": "OperationNameValue",
        "properties.message": "OperationNameValue", "ResourceProviderValue": "ResourceProviderValue",
        "CategoryValue": "CategoryValue", "ResourceId": "ResourceId"})),
    ("azure", "auditlogs"): (87802, (), _prefixed("", known={
        "operationName": "activityDisplayName", "OperationName": "activityDisplayName",
        "properties.message": "activityDisplayName", "ActivityDisplayName": "activityDisplayName",
        "Category": "category", "LoggedByService": "loggedByService"})),
}


def wazuh_source(rule: Any) -> Source:
    p, c, s = product_of(rule), *_ls(rule)[1:]
    if p == "windows":
        def names(name: str) -> str:
            if name.startswith("ala."):
                raise NotConvertible(ONLY_ALA)
            if name in _WAZUH_SYSTEM:
                return _WAZUH_SYSTEM[name]
            if not re.fullmatch(r"[A-Za-z0-9_]+", name):
                raise NotConvertible(f"Wazuh has no known field for {name!r} in these logs")
            return "win.eventdata." + name[:1].lower() + name[1:]
        channels, ids = windows_scope(rule)
        if c in SYSMON:
            if not all(i in WAZUH_SYSMON for i in ids):
                raise NotConvertible("Wazuh has no base rule for this Sysmon event")
            return Source(parents=tuple(WAZUH_SYSMON[i] for i in ids), fields=names)
        if s in _WAZUH_CHANNEL_SIDS:
            return Source(parents=(_WAZUH_CHANNEL_SIDS[s],), fields=names)
        one = ([("win.system.channel", tuple(channels))] if channels else []) + (
            [("win.system.eventID", tuple(str(i) for i in ids))] if ids else [])
        return Source(parents=(60000,), any_of=(tuple(one),) if one else (), fields=names)
    hit = _WAZUH_CLOUD.get((p, s or "audit"))
    if hit:
        sid, extra, names = hit
        return Source(parents=(sid,), any_of=(tuple((f, (v,)) for f, v in extra),) if extra else (), fields=names)
    raise _unknown(rule, "Wazuh")
