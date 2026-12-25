"""SIEM-native shapes: ECS passthrough (Elastic, ALA HTTPS ingest, PCAP analysis), Wazuh alerts and
Splunk search results, plus a generic text fallback.

Events that ALA itself wrote back to a SIEM are refused here so ALA never re-analyses its
own alerts (feedback loops).
"""
from __future__ import annotations

import copy
import re
from typing import Any, Callable

from ..schema.event import Event, as_list, get, set_if, set_path
from ..util.jsonutil import safe_loads
from ..util.net import norm_ip
from ..util.timeutil import TimeParseError, parse_time
from .base import ParseError, Parser, RawRecord, SkipRecord, as_dict, as_text, strip_reserved, to_int
from .network import external_alert
from .syslog_header import parse_header

SPLUNK_SOURCETYPES = {
    "xmlwineventlog": "windows", "wineventlog": "windows", "xmlwineventlog:security": "windows",
    "xmlwineventlog:microsoft-windows-sysmon/operational": "windows", "wineventlog:security": "windows",
    "linux_secure": "syslog", "syslog": "syslog", "linux_audit": "auditd", "linux:audit": "auditd",
    "aws:cloudtrail": "aws_cloudtrail", "aws:cloudwatchlogs:vpcflow": "aws_vpcflow",
    "aws:cloudwatch:guardduty": "aws_guardduty", "azure:aad:signin": "azure", "azure:aad:audit": "azure",
    "mscs:azure:eventhub": "azure", "azure:monitor:activity": "azure", "google:gcp:pubsub:message": "gcp_audit",
    "suricata": "suricata", "bro:conn:json": "zeek", "bro:dns:json": "zeek", "bro:http:json": "zeek",
    "zeek:conn:json": "zeek", "zeek:dns:json": "zeek", "snort": "snort", "isc:bind:query": "dns",
    "cef": "firewall", "pan:traffic": "firewall", "cisco:asa": "firewall", "kube:apiserver:audit": "k8s_audit",
}


def _infer_logsource(ev: Event) -> None:
    ala = ev.setdefault("ala", {})
    cats = as_list(get(ev, "event.category"))
    types = as_list(get(ev, "event.type"))
    module = get(ev, "event.module") or ""
    if not ala.get("product"):
        os_type = get(ev, "host.os.type") or get(ev, "host.os.family") or ""
        ala["product"] = (os_type or module or "generic").lower()
    if "category" in ala and ala["category"] is None:
        # the sender says "no Sigma category" (the Rust fast path does, to match ALA's own syslog parser)
        ala.pop("category")
    elif not ala.get("category"):
        if "process" in cats and "start" in types:
            ala["category"] = "process_creation"
        elif get(ev, "dns.question.name"):
            ala["category"] = "dns"
        elif "network" in cats:
            ala["category"] = "network_connection"
        elif "file" in cats:
            ala["category"] = "file_event"


class ECSParser(Parser):
    names = ("ecs", "elastic", "json_ecs", "pcap", "ala")
    is_own_alert: Callable[[str, dict], bool] | None = None      # set by the pipeline, which has the keys

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        docs = doc if isinstance(doc, list) else [doc]
        out = []
        for d in docs:
            if not isinstance(d, dict):
                continue
            if self.is_own_alert is not None and isinstance(d.get("ala"), dict) and d["ala"].get("alert") \
                    and self.is_own_alert(rec.tenant, d):
                raise SkipRecord()  # ALA's own signed alert, written back to a SIEM
            # Fields under `ala` steer detection, scoring and training: only ALA's own components may set them.
            ev = copy.deepcopy(strip_reserved(d, rec.meta.get("origin")))
            ts = ev.get("@timestamp") or get(ev, "event.created") or get(ev, "event.ingested")
            original = get(ev, "event.original")
            base = self.make(rec, ts, original=original if original is not None else None,
                             raw_event_id=get(ev, "ala.raw_event_id") or rec.raw_event_id or ev.get("_id"))
            ala = dict(ev.get("ala") or {})
            ala.update({k: v for k, v in base["ala"].items() if k in ("tenant", "source")})
            for k in ("product", "service", "category"):
                if rec.meta.get(k) and not ala.get(k):
                    ala[k] = rec.meta[k]
            ev["ala"] = ala
            ev["@timestamp"] = base["@timestamp"]
            evt = ev.setdefault("event", {})
            evt.setdefault("kind", "event")
            if base["event"].get("timezone") and not evt.get("timezone"):
                evt["timezone"] = base["event"]["timezone"]     # the offset of the original timestamp
            if original is not None:
                evt["original"] = base["event"].get("original")
            if ala.get("raw_event_id") is None and base["ala"].get("raw_event_id"):
                ala["raw_event_id"] = base["ala"]["raw_event_id"]
            _infer_logsource(ev)
            out.append(ev)
        if not out:
            raise ParseError("no ECS documents")
        return out


_SIGMA_INFO = re.compile(r"Sigma rule (\S{1,200})")
WAZUH_LEVEL_SCORE = lambda level: int(min(95, max(10, level * 6)))  # noqa: E731


class WazuhParser(Parser):
    names = ("wazuh", "wazuh_alert", "wazuh_archive")
    is_own_alert: Callable[[str, dict], bool] | None = None

    def __init__(self) -> None:
        self._delegates: dict[str, Parser] = {}

    def _delegate(self, name: str) -> Parser:
        if name not in self._delegates:
            from . import create_parser
            self._delegates[name] = create_parser(name)
        return self._delegates[name]

    def _is_own(self, tenant: str, doc: dict[str, Any]) -> bool:
        """The group alone proves nothing: Wazuh gives it to any line containing "ala_alert: ", for example a
        failed login of a "user" with that name. ALA must know the alert's ID too."""
        if self.is_own_alert is None:
            return False
        oid = _wazuh_alert_id(doc)
        return oid is not None and self.is_own_alert(tenant, {"compact": True, "ala": {
            "tenant": tenant, "detection_id": oid, "incident_id": oid}})

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if not isinstance(doc, dict):
            raise ParseError("Wazuh alert must be a JSON object")
        # ALA's own alerts come back under the groups of ala_rules.xml. Compare whole names: "privilege_escalation"
        # contains "ala" too. Fields under `data` come from the log itself, so they must not decide this.
        groups = {str(g).strip().lower() for g in as_list(get(doc, "rule.groups"))}
        if groups & {"ala", "ala_low", "ala_medium", "ala_high", "ala_critical"} and self._is_own(rec.tenant, doc):
            raise SkipRecord()
        events: list[Event] = []
        if get(doc, "data.win.system"):
            events = self._delegate("windows").parse(RawRecord(rec.tenant, rec.source_id, "windows", doc,
                                                               rec.received_at, rec.raw_event_id, rec.meta))
        elif doc.get("full_log"):
            decoder = str(get(doc, "decoder.name") or get(doc, "decoder.parent") or "")
            target = "auditd" if "audit" in decoder else ("syslog" if parse_header(doc["full_log"]) else None)
            if target:
                try:
                    events = self._delegate(target).parse(RawRecord(rec.tenant, rec.source_id, target,
                                                                    doc["full_log"], rec.received_at,
                                                                    rec.raw_event_id, rec.meta))
                    events += self._delegate(target).flush()
                except (ParseError, SkipRecord):
                    events = []
        if not events:
            ev = self.make(rec, doc.get("timestamp"), original=doc.get("full_log") or doc,
                           raw_event_id=doc.get("id"), product="wazuh", service=str(get(doc, "decoder.name") or
                                                                                    "alert"))
            ev["message"] = doc.get("full_log") or get(doc, "rule.description")
            src = get(doc, "data.srcip")
            if src:
                set_path(ev, "source.ip", src)
            set_if(ev, "user.name", get(doc, "data.srcuser") or get(doc, "data.dstuser"))
            ev["event"].update({"category": ["host"], "type": ["info"], "action": "wazuh-alert"})
            events = [ev]
        ev = events[0]
        agent = as_dict(doc.get("agent"))
        agent_name = as_text(agent.get("name"))
        if agent_name and not get(ev, "host.name"):
            ev.setdefault("host", {})["name"] = agent_name
        set_if(ev, "agent.id", as_text(agent.get("id")))
        set_if(ev, "agent.name", agent_name)
        level = to_int(get(doc, "rule.level"), 0) or 0
        ev["ala"]["raw_event_id"] = doc.get("id") or ev["ala"].get("raw_event_id")
        if level >= 7:
            external_alert(ev, source="wazuh", sig_id=str(get(doc, "rule.id")),
                           name=str(get(doc, "rule.description") or "wazuh rule"), severity=WAZUH_LEVEL_SCORE(level),
                           category=",".join(str(g) for g in as_list(get(doc, "rule.groups"))) or None,
                           techniques=as_list(get(doc, "rule.mitre.id")),
                           tactics=as_list(get(doc, "rule.mitre.tactic")))
            m = _SIGMA_INFO.fullmatch(as_text(get(doc, "rule.info")) or "")
            if m and {"ala", "sigma"} <= groups:
                # a rule that ALA itself put into the manager; rule.* comes from the manager, never from the log
                ev["ala"]["external_alert"]["same_as"] = m[1]
        return events


def _wazuh_alert_id(doc: dict[str, Any]) -> str | None:
    """The alert ID in the one line ALA sends to Wazuh (``... ala_alert: {json}``)."""
    _, sep, tail = str(doc.get("full_log") or "").partition("ala_alert: ")
    try:
        compact = safe_loads(tail, max_bytes=65536) if sep else None
    except ValueError:
        compact = None
    oid = compact.get("id") if isinstance(compact, dict) else get(doc, "data.id")
    return oid if isinstance(oid, str) else None


class SplunkParser(Parser):
    names = ("splunk", "splunk_result")

    def __init__(self, mapping: dict[str, str] | None = None) -> None:
        self.mapping = {k.lower(): v for k, v in (mapping or SPLUNK_SOURCETYPES).items()}
        self._delegates: dict[str, Parser] = {}

    def _delegate(self, name: str) -> Parser:
        if name not in self._delegates:
            from . import create_parser
            self._delegates[name] = create_parser(name)
        return self._delegates[name]

    def parse(self, rec: RawRecord) -> list[Event]:
        doc = rec.json()
        if not isinstance(doc, dict) or "_raw" not in doc:
            raise ParseError("Splunk result without _raw")
        st = str(doc.get("sourcetype") or "").lower()
        if st.startswith("ala:") or doc.get("index") == "ala":
            raise SkipRecord()
        target = self.mapping.get(st) or next((v for k, v in self.mapping.items() if st.startswith(k)), None)
        raw = doc["_raw"]
        sub = RawRecord(rec.tenant, rec.source_id, target or "generic", raw, rec.received_at,
                        rec.raw_event_id or (f"{doc.get('index')}:{doc.get('_cd')}" if doc.get("_cd") else None),
                        dict(rec.meta, sender_host=doc.get("host")))
        parser = self._delegate(target or "generic")
        events = parser.parse(sub) + parser.flush()
        for ev in events:
            if doc.get("host") and not get(ev, "host.name"):
                ev.setdefault("host", {})["name"] = doc["host"]
            set_if(ev, "ala.splunk.sourcetype", doc.get("sourcetype"))
            set_if(ev, "ala.splunk.index", doc.get("index"))
        return events


def _own_time(doc: dict[str, Any]) -> Any:
    """When the application says it happened. A field called "time" may also be a duration or a time of day: that is no
    date, and then the time of arrival counts."""
    for k in ("@timestamp", "timestamp", "time", "ts"):
        try:
            if doc.get(k) not in (None, "") and parse_time(doc[k]).year >= 2000:
                return doc[k]
        except TimeParseError:
            continue
    return None


# Who did it, from where and on which machine, under the names that applications commonly use for it. "host" is not one of
# them: in a web application it is what the client asked for, so the client could choose it.
_WHO_AND_WHERE = (("source.ip", ("client_ip", "remote_addr", "remote_ip", "src_ip", "source_ip", "ip")),
                  ("user.name", ("user", "username", "user_name", "email")),
                  ("host.name", ("hostname",)))


def _who_and_where(ev: Event, doc: dict[str, Any]) -> None:
    for path, names in _WHO_AND_WHERE:
        for name in names:
            v = doc.get(name)
            v = norm_ip(v) if path == "source.ip" else v.strip()[:256] if isinstance(v, str) else None
            if v:
                set_path(ev, path, v)
                break


class GenericParser(Parser):
    """Any other log. The fields of a JSON line (one object per line, as many applications write) can be used in rules."""

    names = ("generic", "text", "raw")

    def parse(self, rec: RawRecord) -> list[Event]:
        p = rec.payload
        line = "" if isinstance(p, dict) else rec.text().rstrip("\r\n")
        if line.lstrip()[:1] == "{":
            try:
                p = safe_loads(line)
            except ValueError:                              # broken JSON is still a line worth keeping
                pass
        if isinstance(p, dict):
            ev = self.make(rec, _own_time(p), original=line or p, product="generic", service="json")
            ev["message"] = (line or str(p.get("message") or p.get("msg") or ""))[:8192]
            ev["ala"]["native"] = {k: v for k, v in p.items() if k != "ala" and not isinstance(v, list)}
            _who_and_where(ev, p)
        else:
            if not line.strip():
                raise SkipRecord()
            hdr = parse_header(line)
            ev = self.make(rec, hdr.ts if hdr else None, original=line, product="generic",
                           service=(hdr.program.lower() if hdr else "text"))
            ev["message"] = (hdr.msg if hdr else line)[:8192]
            if hdr and hdr.host:
                ev["host"] = {"name": hdr.host}
        ev["event"].update({"category": ["host"], "type": ["info"], "action": "log-line"})
        return [ev]
