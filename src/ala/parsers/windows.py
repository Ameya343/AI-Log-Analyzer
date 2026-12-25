"""Windows Event Log parser: Security, System, Sysmon, PowerShell, Defender, Firewall.

Accepted shapes (auto-detected):

* Event XML (``<Event xmlns=...>``) from WEF, Splunk ``XmlWinEventLog`` or exports
* Winlogbeat / Elastic Agent JSON (``winlog.*``)
* NXLog / Splunk-extracted / OTRF flat JSON (``EventID`` or ``EventCode`` at top level)
* Wazuh ``data.win.system`` / ``data.win.eventdata`` (lowerCamelCase keys)
* EVTX-to-JSON dumps (``{"Event": {"System": ..., "EventData": ...}}``)

XML is parsed with defusedxml, so entity-expansion and external-entity attacks in
crafted events are refused.
"""
from __future__ import annotations

import re
from typing import Any, Callable

from defusedxml import ElementTree as SafeET

from ..schema.event import Event, add_unique, get, set_if, set_path
from ..util.net import norm_ip
from .base import ParseError, Parser, RawRecord
from .dns import dns_fields

LOGON_TYPES = {"0": "System", "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
               "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive",
               "11": "CachedInteractive", "12": "CachedRemoteInteractive", "13": "CachedUnlock"}

LOGON_FAILURE = {
    "0xc000006a": "bad password", "0xc0000064": "no such user", "0xc000006d": "bad user name or password",
    "0xc0000234": "account locked out", "0xc0000072": "account disabled", "0xc000006f": "outside logon hours",
    "0xc0000070": "workstation restriction", "0xc0000193": "account expired", "0xc0000071": "password expired",
    "0xc0000133": "clock skew", "0xc0000224": "password must change", "0xc000015b": "logon type not granted",
    "0xc000005e": "no logon servers", "0xc0000413": "authentication firewall",
}
KERBEROS_FAILURE = {"0x6": "no such user", "0x12": "account disabled or locked", "0x17": "password expired",
                    "0x18": "bad password", "0x25": "clock skew"}

SYSMON_CATEGORY = {
    1: "process_creation", 2: "file_change", 3: "network_connection", 5: "process_termination", 6: "driver_load",
    7: "image_load", 8: "create_remote_thread", 9: "raw_access_thread", 10: "process_access", 11: "file_event",
    12: "registry_add", 13: "registry_set", 14: "registry_rename", 15: "create_stream_hash", 17: "pipe_created",
    18: "pipe_created", 19: "wmi_event", 20: "wmi_event", 21: "wmi_event", 22: "dns_query", 23: "file_delete",
    24: "clipboard_capture", 25: "process_tampering", 26: "file_delete_detected", 27: "file_block_executable",
    28: "file_block_shredding", 29: "file_executable_detected",
}

_SYSTEM_FLAT_KEYS = {
    "EventID", "EventCode", "Channel", "LogName", "Hostname", "Computer", "ComputerName", "EventTime",
    "TimeCreated", "@timestamp", "_time", "timestamp", "RecordNumber", "EventRecordID", "SourceName",
    "ProviderName", "Provider_Name", "Message", "Keywords", "Level", "Task", "Opcode", "ProcessID",
    "ThreadID", "Severity", "SeverityValue", "EventType", "Version", "Category", "SourceModuleName",
    "SourceModuleType", "EventReceivedTime", "host", "source", "sourcetype", "index", "_raw",
}


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _hex_int(value: Any) -> int | None:
    if value in (None, "", "-"):
        return None
    s = str(value).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def parse_xml(text: str) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    try:
        root = SafeET.fromstring(text.encode("utf-8") if isinstance(text, str) else text)
    except Exception as exc:  # defusedxml raises several exception types
        raise ParseError(f"invalid Windows event XML: {exc}") from exc
    if _strip_ns(root.tag) != "Event":
        raise ParseError("XML root is not <Event>")
    sysd: dict[str, Any] = {}
    data: dict[str, Any] = {}
    message = None
    for child in root:
        tag = _strip_ns(child.tag)
        if tag == "System":
            for el in child:
                t = _strip_ns(el.tag)
                if t == "Provider":
                    sysd["provider"] = el.get("Name")
                elif t == "EventID":
                    sysd["event_id"] = el.text
                elif t == "TimeCreated":
                    sysd["time"] = el.get("SystemTime")
                elif t == "EventRecordID":
                    sysd["record_id"] = el.text
                elif t == "Execution":
                    sysd["process_id"] = el.get("ProcessID")
                    sysd["thread_id"] = el.get("ThreadID")
                elif t == "Security":
                    sysd["user_sid"] = el.get("UserID")
                elif t == "Correlation":
                    sysd["activity_id"] = el.get("ActivityID")
                elif t in ("Channel", "Computer", "Level", "Task", "Opcode", "Keywords", "Version"):
                    sysd[t.lower()] = el.text
        elif tag == "EventData":
            unnamed = 0
            for el in child:
                name = el.get("Name")
                if not name:
                    unnamed += 1
                    name = f"param{unnamed}"
                data[name] = el.text if el.text is not None else ""
        elif tag == "UserData":
            for sub in child:
                for el in sub:
                    data[_strip_ns(el.tag)] = el.text if el.text is not None else ""
        elif tag == "RenderingInfo":
            for el in child:
                if _strip_ns(el.tag) == "Message":
                    message = el.text
    return sysd, data, message


def _lower_camel_to_pascal(d: Any) -> dict[str, Any]:
    if not isinstance(d, dict):
        return {}
    return {(k[:1].upper() + k[1:]) if k else k: v for k, v in d.items() if isinstance(k, str)}


def from_json(doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    if "winlog" in doc and isinstance(doc["winlog"], dict):
        w = doc["winlog"]
        data = dict(w["event_data"]) if isinstance(w.get("event_data"), dict) else {}
        if isinstance(w.get("user_data"), dict):
            data.update(w["user_data"])
        sysd = {"event_id": w.get("event_id") or get(doc, "event.code"), "channel": w.get("channel"),
                "provider": w.get("provider_name"), "computer": w.get("computer_name") or get(doc, "host.name"),
                "record_id": w.get("record_id"), "time": doc.get("@timestamp"),
                "process_id": get(w, "process.pid"), "thread_id": get(w, "process.thread.id"),
                "user_sid": get(w, "user.identifier"), "activity_id": w.get("activity_id")}
        return sysd, data, doc.get("message")
    win = get(doc, "data.win") or doc.get("win")
    if isinstance(win, dict) and isinstance(win.get("system"), dict):
        s = win["system"]
        sysd = {"event_id": s.get("eventID"), "channel": s.get("channel"), "provider": s.get("providerName"),
                "computer": s.get("computer"), "record_id": s.get("eventRecordID"),
                "time": s.get("systemTime") or doc.get("timestamp"), "process_id": s.get("processID"),
                "thread_id": s.get("threadID"), "level": s.get("level")}
        return sysd, _lower_camel_to_pascal(win.get("eventdata") or {}), s.get("message") or doc.get("full_log")
    ev = doc.get("Event")
    if isinstance(ev, dict) and "System" in ev:
        s = ev["System"]

        def attr(v: Any, name: str) -> Any:
            if isinstance(v, dict):
                return (v.get("#attributes") or v.get("@attributes") or v).get(name) or v.get(f"@{name}")
            return v

        eid = s.get("EventID")
        if isinstance(eid, dict):
            eid = eid.get("#text") or eid.get("value")
        sysd = {"event_id": eid, "channel": s.get("Channel"), "provider": attr(s.get("Provider"), "Name"),
                "computer": s.get("Computer"), "record_id": s.get("EventRecordID"),
                "time": attr(s.get("TimeCreated"), "SystemTime"),
                "process_id": attr(s.get("Execution"), "ProcessID")}
        data = ev.get("EventData") or {}
        if isinstance(data, dict) and isinstance(data.get("Data"), list):
            data = {d.get("@Name", f"param{i}"): d.get("#text") for i, d in enumerate(data["Data"])
                    if isinstance(d, dict)}
        ud = ev.get("UserData")
        if isinstance(ud, dict):
            for v in ud.values():
                if isinstance(v, dict):
                    data.update({k: x for k, x in v.items() if not k.startswith(("#", "@"))})
        return sysd, dict(data or {}), None
    if "EventID" in doc or "EventCode" in doc:
        sysd = {"event_id": doc.get("EventID", doc.get("EventCode")),
                "channel": doc.get("Channel") or doc.get("LogName"),
                "provider": doc.get("SourceName") or doc.get("ProviderName") or doc.get("Provider_Name"),
                "computer": doc.get("Hostname") or doc.get("Computer") or doc.get("ComputerName") or doc.get("host"),
                "record_id": doc.get("RecordNumber") or doc.get("EventRecordID"),
                "time": doc.get("EventTime") or doc.get("TimeCreated") or doc.get("@timestamp")
                or doc.get("_time") or doc.get("timestamp"),
                "process_id": doc.get("ProcessID"), "thread_id": doc.get("ThreadID")}
        data = {k: v for k, v in doc.items() if k not in _SYSTEM_FLAT_KEYS and not isinstance(v, (dict, list))}
        return sysd, data, doc.get("Message")
    raise ParseError("JSON is not a recognised Windows event shape")


def _service_for(channel: str, provider: str) -> str:
    c = (channel or "").lower()
    p = (provider or "").lower()
    if c == "security":
        return "security"
    if c == "system":
        return "system"
    if "sysmon" in c or "sysmon" in p:
        return "sysmon"
    if "powershell" in c or c == "windows powershell":
        return "powershell" if "operational" in c else "powershell-classic"
    if "windows defender" in c:
        return "windefend"
    if "firewall with advanced security" in c:
        return "firewall-as"
    if "taskscheduler" in c:
        return "taskscheduler"
    if "dns-client" in c:
        return "dns-client"
    if "bits-client" in c:
        return "bits-client"
    if "wmi-activity" in c:
        return "wmi"
    if "applocker" in c:
        return "applocker"
    if "codeintegrity" in c:
        return "codeintegrity"
    if "terminalservices" in c or "remotedesktop" in c:
        return "terminalservices"
    return re.sub(r"[^a-z0-9]+", "-", c).strip("-") or "unknown"


def _split_user(value: Any) -> tuple[str | None, str | None]:
    if value in (None, "", "-"):
        return None, None
    s = str(value)
    if "\\" in s:
        dom, name = s.split("\\", 1)
        return name, dom
    return s, None


def _user(ev: Event, name: Any, domain: Any = None, sid: Any = None, prefix: str = "user") -> None:
    n, d = _split_user(name)
    if n is None:
        return
    set_if(ev, f"{prefix}.name", n)
    set_if(ev, f"{prefix}.domain", d or domain)
    set_if(ev, f"{prefix}.id", sid)


def _basename(path: Any) -> str | None:
    if not path:
        return None
    return re.split(r"[\\/]", str(path))[-1]


def _proc(ev: Event, prefix: str, image: Any, pid: Any = None, cmd: Any = None, guid: Any = None) -> None:
    if image:
        set_if(ev, f"{prefix}.executable", image)
        set_if(ev, f"{prefix}.name", _basename(image))
    p = _hex_int(pid)
    if p is not None:
        set_path(ev, f"{prefix}.pid", p)
    set_if(ev, f"{prefix}.command_line", cmd)
    if guid:
        set_if(ev, f"{prefix}.entity_id", str(guid).strip("{}").lower())


def _src_ip(ev: Event, ip: Any, port: Any = None, path: str = "source") -> None:
    n = norm_ip(ip)
    if n:
        set_path(ev, f"{path}.ip", n)
        p = _hex_int(port)
        if p:
            set_path(ev, f"{path}.port", p)


def _ecs(ev: Event, category: list[str] | str, types: list[str] | str, action: str, outcome: str | None = None) -> None:
    ev["event"]["category"] = category if isinstance(category, list) else [category]
    ev["event"]["type"] = types if isinstance(types, list) else [types]
    ev["event"]["action"] = action
    if outcome:
        ev["event"]["outcome"] = outcome


# ---------------------------------------------------------------------------- Security
def _logon(ev: Event, d: dict, success: bool) -> None:
    _user(ev, d.get("TargetUserName"), d.get("TargetDomainName"), d.get("TargetUserSid"))
    _src_ip(ev, d.get("IpAddress"), d.get("IpPort"))
    set_if(ev, "source.domain", d.get("WorkstationName"))
    lt = str(d.get("LogonType", "")).strip()
    if lt:
        set_path(ev, "winlog.logon.type", LOGON_TYPES.get(lt, lt))
    set_if(ev, "winlog.logon.id", d.get("TargetLogonId"))
    _proc(ev, "process", d.get("ProcessName"), d.get("ProcessId"))
    if success:
        _ecs(ev, "authentication", "start", "logged-in", "success")
    else:
        _ecs(ev, "authentication", "start", "logon-failed", "failure")
        code = str(d.get("SubStatus") or d.get("Status") or "").lower()
        if code in ("0x0", "", "-"):
            code = str(d.get("Status") or "").lower()
        set_if(ev, "event.reason", LOGON_FAILURE.get(code, code or None))


def _sec_4648(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _user(ev, d.get("TargetUserName"), d.get("TargetDomainName"), prefix="user.target")
    set_if(ev, "destination.domain", d.get("TargetServerName"))
    _src_ip(ev, d.get("IpAddress"), d.get("IpPort"))
    _proc(ev, "process", d.get("ProcessName"), d.get("ProcessId"))
    _ecs(ev, "authentication", "start", "logged-in-explicit", "success")


def _sec_4672(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    set_if(ev, "winlog.logon.id", d.get("SubjectLogonId"))
    _ecs(ev, "authentication", "info", "special-privileges-assigned", "success")


def _sec_4688(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _proc(ev, "process", d.get("NewProcessName"), d.get("NewProcessId"), d.get("CommandLine"))
    _proc(ev, "process.parent", d.get("ParentProcessName"), d.get("ProcessId"))
    # Aliases so Sigma process_creation rules match 4688 the same way as Sysmon 1.
    d.setdefault("Image", d.get("NewProcessName"))
    if d.get("ParentProcessName"):
        d.setdefault("ParentImage", d.get("ParentProcessName"))
    if d.get("SubjectUserName"):
        d.setdefault("User", f"{d.get('SubjectDomainName', '')}\\{d.get('SubjectUserName')}")
    _ecs(ev, "process", "start", "process-created", "success")


def _sec_service(ev: Event, d: dict) -> None:
    set_if(ev, "service.name", d.get("ServiceName"))
    set_if(ev, "service.type", d.get("ServiceType"))
    image = d.get("ImagePath") or d.get("ServiceFileName")
    if image:
        d.setdefault("ImagePath", image)
    _user(ev, d.get("SubjectUserName") or d.get("AccountName") or d.get("ServiceAccount"),
          d.get("SubjectDomainName"))
    _ecs(ev, "configuration", "creation", "service-installed", "success")


def _sec_task(action: str) -> Callable[[Event, dict], None]:
    def fn(ev: Event, d: dict) -> None:
        _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
        set_if(ev, "winlog.task_name", d.get("TaskName"))
        _ecs(ev, "configuration", "creation" if action == "created" else "change", f"scheduled-task-{action}",
             "success")
    return fn


def _sec_account(action: str, types: list[str]) -> Callable[[Event, dict], None]:
    def fn(ev: Event, d: dict) -> None:
        _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
        _user(ev, d.get("TargetUserName"), d.get("TargetDomainName"), d.get("TargetSid"), prefix="user.target")
        _ecs(ev, "iam", types, action, "success")
    return fn


def _member_name(d: dict) -> str | None:
    m = d.get("MemberName")
    if m and m not in ("-", ""):
        cn = re.match(r"(?i)^CN=([^,]+)", m)
        return cn.group(1) if cn else m
    return d.get("MemberSid")


def _sec_group(action: str) -> Callable[[Event, dict], None]:
    def fn(ev: Event, d: dict) -> None:
        _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
        set_if(ev, "group.name", d.get("TargetUserName"))
        set_if(ev, "group.domain", d.get("TargetDomainName"))
        set_if(ev, "group.id", d.get("TargetSid"))
        set_if(ev, "user.target.name", _member_name(d))
        _ecs(ev, "iam", ["group", "change"], action, "success")
    return fn


def _sec_4740(ev: Event, d: dict) -> None:
    _user(ev, d.get("TargetUserName"), d.get("TargetDomainName"), prefix="user.target")
    set_if(ev, "source.domain", d.get("TargetDomainName"))
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"))
    _ecs(ev, "iam", ["user", "change"], "account-locked-out", "success")


def _sec_kerberos(ev: Event, d: dict, eid: int) -> None:
    _user(ev, d.get("TargetUserName"), d.get("TargetDomainName"), d.get("TargetSid"))
    _src_ip(ev, d.get("IpAddress"), d.get("IpPort"))
    status = str(d.get("Status", "0x0")).lower()
    if eid == 4771:
        _ecs(ev, "authentication", "start", "kerberos-preauth-failed", "failure")
        set_if(ev, "event.reason", KERBEROS_FAILURE.get(status, status))
    elif eid == 4768:
        ok = status in ("0x0", "0")
        _ecs(ev, "authentication", "start", "kerberos-tgt-requested", "success" if ok else "failure")
        if not ok:
            set_if(ev, "event.reason", KERBEROS_FAILURE.get(status, status))
    else:
        set_if(ev, "service.name", d.get("ServiceName"))
        ok = status in ("0x0", "0")
        _ecs(ev, "authentication", "start", "kerberos-service-ticket-requested", "success" if ok else "failure")


def _sec_4776(ev: Event, d: dict) -> None:
    _user(ev, d.get("TargetUserName"))
    set_if(ev, "source.domain", d.get("Workstation"))
    status = str(d.get("Status", "0x0")).lower()
    ok = status in ("0x0", "0")
    _ecs(ev, "authentication", "start", "ntlm-credential-validation", "success" if ok else "failure")
    if not ok:
        set_if(ev, "event.reason", LOGON_FAILURE.get(status, status))


def _sec_4662(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _ecs(ev, "iam", "access", "directory-object-operation", "success")


def _sec_share(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _src_ip(ev, d.get("IpAddress"), d.get("IpPort"))
    set_if(ev, "file.path", d.get("RelativeTargetName"))
    _ecs(ev, ["network", "file"], "access", "network-share-object-accessed", "success")


def _sec_log_cleared(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _ecs(ev, "configuration", "deletion", "audit-log-cleared", "success")


def _sec_audit_policy(ev: Event, d: dict) -> None:
    _user(ev, d.get("SubjectUserName"), d.get("SubjectDomainName"), d.get("SubjectUserSid"))
    _ecs(ev, "configuration", "change", "audit-policy-changed", "success")


def _sec_wfp(ev: Event, d: dict, allowed: bool) -> None:
    direction = str(d.get("Direction", ""))
    _proc(ev, "process", d.get("Application"), d.get("ProcessID"))
    _src_ip(ev, d.get("SourceAddress"), d.get("SourcePort"))
    _src_ip(ev, d.get("DestAddress"), d.get("DestPort"), "destination")
    proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(str(d.get("Protocol")))
    set_if(ev, "network.transport", proto)
    set_if(ev, "network.direction", "egress" if "14593" in direction else ("ingress" if "14592" in direction
                                                                           else None))
    _ecs(ev, "network", "allowed" if allowed else "denied", "network-connection-" +
         ("allowed" if allowed else "blocked"), "success" if allowed else "failure")


# --------------------------------------------------------------------------- Sysmon
def _sysmon(ev: Event, d: dict, eid: int) -> None:
    user = d.get("User")
    if user:
        _user(ev, user)
    if eid == 1:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), d.get("CommandLine"), d.get("ProcessGuid"))
        _proc(ev, "process.parent", d.get("ParentImage"), d.get("ParentProcessId"), d.get("ParentCommandLine"),
              d.get("ParentProcessGuid"))
        set_if(ev, "process.working_directory", d.get("CurrentDirectory"))
        set_if(ev, "process.pe.original_file_name", d.get("OriginalFileName"))
        _hashes(ev, d.get("Hashes"), "process.hash")
        _ecs(ev, "process", "start", "process-created", "success")
    elif eid == 3:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        _src_ip(ev, d.get("SourceIp"), d.get("SourcePort"))
        _src_ip(ev, d.get("DestinationIp"), d.get("DestinationPort"), "destination")
        set_if(ev, "destination.domain", d.get("DestinationHostname"))
        set_if(ev, "source.domain", d.get("SourceHostname"))
        set_if(ev, "network.transport", (d.get("Protocol") or "").lower() or None)
        initiated = str(d.get("Initiated", "")).lower() == "true"
        set_path(ev, "network.direction", "egress" if initiated else "ingress")
        _ecs(ev, "network", ["connection", "start"], "network-connection", "success")
    elif eid == 5:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        _ecs(ev, "process", "end", "process-terminated", "success")
    elif eid in (7, 6):
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        set_if(ev, "file.path", d.get("ImageLoaded"))
        _ecs(ev, ["process", "driver"] if eid == 6 else "process", "info", "image-loaded", "success")
    elif eid in (8, 10):
        _proc(ev, "process", d.get("SourceImage"), d.get("SourceProcessId"), guid=d.get("SourceProcessGUID")
              or d.get("SourceProcessGuid"))
        _proc(ev, "process.target", d.get("TargetImage"), d.get("TargetProcessId"),
              guid=d.get("TargetProcessGUID") or d.get("TargetProcessGuid"))
        _ecs(ev, "process", "access", "process-accessed" if eid == 10 else "remote-thread-created", "success")
    elif eid in (11, 23, 26, 2, 15, 29):
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        set_if(ev, "file.path", d.get("TargetFilename"))
        set_if(ev, "file.name", _basename(d.get("TargetFilename")))
        _ecs(ev, "file", "deletion" if eid in (23, 26) else "creation",
             "file-deleted" if eid in (23, 26) else "file-created", "success")
    elif eid in (12, 13, 14):
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        set_if(ev, "registry.path", d.get("TargetObject"))
        set_if(ev, "registry.data.strings", [d["Details"]] if d.get("Details") else None)
        _ecs(ev, ["registry", "configuration"], "change", "registry-value-set" if eid == 13 else "registry-changed",
             "success")
    elif eid == 22:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        status = str(d.get("QueryStatus", "0"))
        dns_fields(ev, d.get("QueryName") or "", None, {"0": "NOERROR", "9003": "NXDOMAIN", "9501": "NXDOMAIN",
                                                         "1460": "TIMEOUT"}.get(status, status))
        ev["ala"]["category"] = "dns_query"
        answers = []
        for part in str(d.get("QueryResults") or "").split(";"):
            part = part.strip()
            if not part:
                continue
            m = re.match(r"type:\s*(\d+)\s+(\S+)", part)
            if m:
                answers.append({"type": {"5": "CNAME", "28": "AAAA", "1": "A"}.get(m.group(1), m.group(1)),
                                "data": m.group(2)})
            else:
                ip = norm_ip(part)
                if ip:
                    answers.append({"type": "AAAA" if ":" in ip else "A", "data": ip})
                    add_unique(ev, "dns.resolved_ip", ip)
        if answers:
            set_path(ev, "dns.answers", answers)
        _ecs(ev, "network", "protocol", "dns-query", "success")
    elif eid == 25:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        _ecs(ev, "process", "change", "process-tampering", "success")
    else:
        _proc(ev, "process", d.get("Image"), d.get("ProcessId"), guid=d.get("ProcessGuid"))
        _ecs(ev, "host", "info", f"sysmon-{eid}")


def _hashes(ev: Event, value: Any, prefix: str) -> None:
    for part in str(value or "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            set_if(ev, f"{prefix}.{k.strip().lower()}", v.strip().lower())


# ------------------------------------------------------------------------ Other logs
def _powershell(ev: Event, d: dict, eid: int) -> None:
    if eid == 4104:
        set_if(ev, "powershell.file.script_block_text", d.get("ScriptBlockText"))
        set_if(ev, "powershell.file.script_block_id", d.get("ScriptBlockId"))
        set_if(ev, "file.path", d.get("Path"))
        _ecs(ev, "process", "info", "script-block-logged", "success")
    elif eid == 4103:
        set_if(ev, "powershell.command.value", d.get("Payload"))
        _ecs(ev, "process", "info", "module-logged", "success")
    elif eid in (400, 403, 600, 800):
        host_app = d.get("HostApplication")
        if not host_app:
            m = re.search(r"HostApplication=([^\r\n]+)", str(d.get("param3") or d.get("Data") or ""))
            host_app = m.group(1).strip() if m else None
        set_if(ev, "process.command_line", host_app)
        _ecs(ev, "process", "start", "powershell-engine-started", "success")


def _defender(ev: Event, d: dict, eid: int) -> None:
    if eid in (1116, 1117, 1006, 1015):
        set_if(ev, "threat.indicator.description", d.get("Threat Name") or d.get("ThreatName"))
        set_if(ev, "file.path", d.get("Path"))
        _user(ev, d.get("Detection User") or d.get("DetectionUser"))
        _ecs(ev, "malware", "info", "malware-detected", "success")
    elif eid in (5001, 5010, 5012, 5013, 5007, 5004):
        _ecs(ev, "configuration", "change", "defender-protection-changed", "success")
        set_if(ev, "event.reason", {5001: "real-time protection disabled", 5010: "anti-spyware scanning disabled",
                                    5012: "anti-virus scanning disabled", 5013: "tamper protection blocked a change",
                                    5007: "configuration changed", 5004: "real-time protection config changed"}
               .get(eid))


def _firewall_as(ev: Event, d: dict, eid: int) -> None:
    _ecs(ev, "configuration", "change", {2003: "firewall-setting-changed", 2004: "firewall-rule-added",
                                         2005: "firewall-rule-modified", 2006: "firewall-rule-deleted",
                                         2033: "firewall-rules-deleted", 2052: "firewall-rule-deleted",
                                         2097: "firewall-rule-added"}.get(eid, "firewall-changed"), "success")
    _proc(ev, "process", d.get("ModifyingApplication"))
    _user(ev, d.get("ModifyingUser"))


SECURITY: dict[int, Callable[[Event, dict], None]] = {
    4624: lambda ev, d: _logon(ev, d, True),
    4625: lambda ev, d: _logon(ev, d, False),
    4634: lambda ev, d: (_user(ev, d.get("TargetUserName"), d.get("TargetDomainName")),
                         _ecs(ev, "authentication", "end", "logged-out", "success")),
    4647: lambda ev, d: (_user(ev, d.get("TargetUserName"), d.get("TargetDomainName")),
                         _ecs(ev, "authentication", "end", "logged-out", "success")),
    4648: _sec_4648,
    4672: _sec_4672,
    4688: _sec_4688,
    4689: lambda ev, d: (_proc(ev, "process", d.get("ProcessName"), d.get("ProcessId")),
                         _ecs(ev, "process", "end", "process-terminated", "success")),
    4697: _sec_service,
    4698: _sec_task("created"), 4699: _sec_task("deleted"), 4700: _sec_task("enabled"),
    4701: _sec_task("disabled"), 4702: _sec_task("updated"),
    4720: _sec_account("user-account-created", ["user", "creation"]),
    4722: _sec_account("user-account-enabled", ["user", "change"]),
    4723: _sec_account("password-change-attempted", ["user", "change"]),
    4724: _sec_account("password-reset-attempted", ["user", "change"]),
    4725: _sec_account("user-account-disabled", ["user", "change"]),
    4726: _sec_account("user-account-deleted", ["user", "deletion"]),
    4738: _sec_account("user-account-changed", ["user", "change"]),
    4728: _sec_group("added-member-to-group"), 4732: _sec_group("added-member-to-group"),
    4756: _sec_group("added-member-to-group"), 4729: _sec_group("removed-member-from-group"),
    4733: _sec_group("removed-member-from-group"), 4757: _sec_group("removed-member-from-group"),
    4740: _sec_4740,
    4768: lambda ev, d: _sec_kerberos(ev, d, 4768),
    4769: lambda ev, d: _sec_kerberos(ev, d, 4769),
    4771: lambda ev, d: _sec_kerberos(ev, d, 4771),
    4776: _sec_4776,
    4662: _sec_4662,
    5140: _sec_share, 5145: _sec_share,
    1102: _sec_log_cleared,
    4719: _sec_audit_policy,
    4946: lambda ev, d: _ecs(ev, "configuration", "creation", "firewall-rule-added", "success"),
    4947: lambda ev, d: _ecs(ev, "configuration", "change", "firewall-rule-modified", "success"),
    4948: lambda ev, d: _ecs(ev, "configuration", "deletion", "firewall-rule-deleted", "success"),
    4950: lambda ev, d: _ecs(ev, "configuration", "change", "firewall-setting-changed", "success"),
    5156: lambda ev, d: _sec_wfp(ev, d, True),
    5157: lambda ev, d: _sec_wfp(ev, d, False),
}


class WindowsParser(Parser):
    names = ("windows", "wineventlog", "xmlwineventlog", "sysmon", "winlogbeat", "evtx", "windows_xml",
             "windows_json")

    def parse(self, rec: RawRecord) -> list[Event]:
        p = rec.payload
        if isinstance(p, (bytes, bytearray)):
            p = rec.text()
        if isinstance(p, str):
            s = p.lstrip()
            if s.startswith("<"):
                sysd, data, message = parse_xml(s)
                original = p
            else:
                doc = rec.json()
                if not isinstance(doc, dict):
                    raise ParseError("Windows JSON event must be an object")
                sysd, data, message = from_json(doc)
                original = p
        elif isinstance(p, dict):
            sysd, data, message = from_json(p)
            original = None
        else:
            raise ParseError("unsupported payload")
        return [self.build(rec, sysd, data, message, original)]

    def build(self, rec: RawRecord, sysd: dict, data: dict, message: str | None, original: Any) -> Event:
        eid = _hex_int(sysd.get("event_id"))
        if eid is None:
            raise ParseError("Windows event has no EventID")
        channel = str(sysd.get("channel") or "")
        provider = str(sysd.get("provider") or "")
        service = _service_for(channel, provider)
        if service == "system" and "eventlog" in provider.lower() and eid == 104:
            service_handler = "log-cleared"
        else:
            service_handler = service
        category = None
        if service == "sysmon":
            category = SYSMON_CATEGORY.get(eid)
        elif service == "security" and eid == 4688:
            category = "process_creation"
        elif service == "powershell":
            category = {4104: "ps_script", 4103: "ps_module"}.get(eid)
        elif service == "powershell-classic":
            category = "ps_classic_start" if eid == 400 else None
        elif service == "windefend" and eid in (1006, 1015, 1116, 1117):
            category = "antivirus"
        ev = self.make(rec, sysd.get("time"), original=original if original is not None else
                       ({"System": sysd, "EventData": data}), raw_event_id=sysd.get("record_id") and
                       f"{sysd.get('computer')}:{channel}:{sysd.get('record_id')}",
                       product="windows", service=service, category=category)
        data = {k: ("" if v is None else v) for k, v in data.items()}
        w: dict[str, Any] = {"event_id": eid, "channel": channel, "provider_name": provider,
                             "computer_name": sysd.get("computer"), "record_id": sysd.get("record_id"),
                             "event_data": data}
        if sysd.get("process_id"):
            w["process"] = {"pid": _hex_int(sysd.get("process_id"))}
        if sysd.get("user_sid"):
            w["user"] = {"identifier": sysd.get("user_sid")}
        if sysd.get("activity_id"):
            w["activity_id"] = sysd["activity_id"]
        ev["winlog"] = w
        ev["event"].update({"code": str(eid), "provider": provider, "module": "windows",
                            "dataset": f"windows.{service}"})
        comp = sysd.get("computer")
        if comp:
            ev["host"] = {"name": str(comp), "hostname": str(comp).split(".")[0]}
            if "." in str(comp):
                ev["host"]["domain"] = str(comp).split(".", 1)[1]
        ev.setdefault("host", {})["os"] = {"type": "windows", "family": "windows"}
        if message:
            ev["message"] = str(message)[:8192]
        try:
            if service == "security" and eid in SECURITY:
                SECURITY[eid](ev, data)
            elif service == "sysmon":
                _sysmon(ev, data, eid)
            elif service in ("powershell", "powershell-classic"):
                _powershell(ev, data, eid)
            elif service == "windefend":
                _defender(ev, data, eid)
            elif service == "firewall-as":
                _firewall_as(ev, data, eid)
            elif service == "system" and eid in (7045, 4697):
                _sec_service(ev, data)
            elif service_handler == "log-cleared":
                _sec_log_cleared(ev, data)
            elif service == "system" and eid in (7036, 7040):
                set_if(ev, "service.name", data.get("param1"))
                _ecs(ev, "configuration", "change", "service-state-changed" if eid == 7036 else
                     "service-start-type-changed", "success")
            else:
                _ecs(ev, "host", "info", f"windows-event-{eid}")
        except (TypeError, ValueError, AttributeError) as exc:
            raise ParseError(f"Windows {eid} mapping failed: {exc}") from exc
        return ev
