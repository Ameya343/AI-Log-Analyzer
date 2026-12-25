"""Log files in buckets, and rows of log tables, turned into single records. The content is never trusted: sizes are
bounded before and after decompression, XML is read without entities, and files that are not logs are refused."""
from __future__ import annotations

import json
import re
import zlib
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterator

from ..ingest.gate import NotALog
from ..parsers.base import as_dict
from ..parsers.cloud_auto import guess_type
from ..util.jsonutil import safe_loads
from ..util.timeutil import parse_time

MAX_OBJECT = 128 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024
MAX_LEAVES = 500
_YEAR = re.compile(r"(?:(?:year|y|dt|date|day)=)?20\d\d(?:-\d\d){0,2}/")
_DATE = re.compile(r"20\d\d-\d\d-\d\d")
_NOT_LOGS = re.compile(r"(?i)CloudTrail-Digest/|CloudTrail-Insight/|/ConfigSnapshot/|ConfigWritabilityCheckFile|"
                       r"\.(?:parquet|orc|avro|zip|tar|jar|exe|dll|png|jpe?g|pdf|html?)$|AWSLogTestFile|ELBAccessLogTestFile")
_BY_PATH = (("/CloudTrail/", "aws_cloudtrail"), ("/vpcflowlogs/", "aws_vpcflow"), ("/elasticloadbalancing/", "aws_alb"),
            ("/WAFLogs/", "aws_waf"), ("/vpcdnsquerylogs/", "aws_route53_resolver"), ("/GuardDuty/", "aws_guardduty"))


@dataclass(frozen=True)
class Key:
    key: str
    modified: float
    size: int


@dataclass(frozen=True)
class Listing:
    keys: list[Key]
    folders: list[str]
    token: str | None


def not_a_log(key: str) -> bool:
    return bool(_NOT_LOGS.search(key)) or key.endswith("/")


def parse_listing(body: bytes) -> Listing:
    from defusedxml import ElementTree as SafeET
    try:
        root = SafeET.fromstring(body)
    except Exception as exc:  # noqa: BLE001 - defusedxml raises several exception types
        raise NotALog("the bucket listing is not readable") from exc

    def text(node: Any, name: str) -> str:
        for child in node:
            if child.tag.rsplit("}", 1)[-1] == name:
                return child.text or ""
        return ""
    if root.tag.rsplit("}", 1)[-1] != "ListBucketResult":
        raise NotALog("the bucket listing is not readable")
    keys, folders = [], []
    for node in root:
        tag = node.tag.rsplit("}", 1)[-1]
        if tag == "Contents":
            size, when = text(node, "Size"), text(node, "LastModified")
            try:
                keys.append(Key(text(node, "Key"), parse_time(when).timestamp(), int(size or 0)))
            except (ValueError, AttributeError, TypeError):
                continue
        elif tag == "CommonPrefixes":
            folders.append(text(node, "Prefix"))
    token = text(root, "NextContinuationToken") if text(root, "IsTruncated") == "true" else ""
    return Listing([k for k in keys if 0 < len(k.key) <= 1024], [f for f in folders if 0 < len(f) <= 1024], token or None)


def find_leaves(listing: Callable[[str, str | None], Listing], prefix: str) -> list[str]:
    """Folders whose content is ordered by date: those with a year below them, or with files directly in them."""
    out: list[str] = []
    queue: deque[tuple[str, int]] = deque([(prefix, 0)])
    while queue and len(out) < MAX_LEAVES:
        here, depth = queue.popleft()
        page = listing(here, None)
        below = [f for f in page.folders if f.startswith(here) and not _NOT_LOGS.search(f)]
        dated = [f for f in below if _YEAR.fullmatch(f[len(here):]) or _YEAR.fullmatch(f[len(here):].lstrip("/"))]
        if dated or any(not not_a_log(k.key) for k in page.keys):
            out.append(here)
            if dated:
                continue
        if depth < 9:
            queue.extend((f, depth + 1) for f in below[:200])
    return [leaf for i, leaf in enumerate(out) if not any(leaf != o and leaf.startswith(o) for o in out[:i])]


def date_head(leaf: str, key: str) -> str | None:
    """How dates are written after the folder name, as a pattern for ``start_after`` ("" when there is no date)."""
    rest = key[len(leaf):]
    for pattern, layout in ((r"/?20\d\d/\d\d/\d\d/", "%Y/%m/%d/"), (r"/?20\d\d/\d\d/", "%Y/%m/"),
                            (r"/?year=20\d\d/month=\d\d/day=\d\d/", "year=%Y/month=%m/day=%d/"),
                            (r"/?(?:dt|date|day)=20\d\d-\d\d-\d\d", rest.lstrip("/").split("=")[0] + "=%Y-%m-%d"),
                            (r"/?20\d\d-\d\d-\d\d", "%Y-%m-%d")):
        if re.match(pattern, rest):
            return ("/" if rest.startswith("/") else "") + layout
    m = _DATE.search(rest.split("/")[0])                   # E2EXAMPLE.2026-12-24-05.a1b2c3d4.gz
    if m and "%" not in rest[:m.start()]:
        return rest[:m.start()] + "%Y-%m-%d"
    return ""


def start_after(leaf: str, head: str | None, since: float) -> str:
    return leaf + datetime.fromtimestamp(since, timezone.utc).strftime(head) if head else ""


def unpack(body: bytes) -> bytes:
    if body[:2] != b"\x1f\x8b":
        if len(body) > MAX_UNPACKED:
            raise NotALog("a log file that is too large")
        return body
    out, size, rest = [], 0, body
    while rest[:2] == b"\x1f\x8b":                         # several gzip members in one file are normal
        d = zlib.decompressobj(31)
        try:
            chunk = d.decompress(rest, MAX_UNPACKED - size + 1)
        except zlib.error as exc:
            raise NotALog("a damaged gzip file") from exc
        size += len(chunk)
        if size > MAX_UNPACKED:
            raise NotALog("a log file that is too large after unpacking")
        out.append(chunk)
        if not d.eof:
            raise NotALog("an incomplete gzip file")
        rest = d.unused_data
    return b"".join(out)


def _documents(text: str) -> Iterator[Any]:
    """JSON values one after the other, with or without line breaks between them (Firehose writes none)."""
    dec, i, n = json.JSONDecoder(), 0, len(text)
    while True:
        while i < n and text[i] in " \t\r\n,":
            i += 1
        if i >= n:
            return
        try:
            doc, i = dec.raw_decode(text, i)
        except (ValueError, RecursionError) as exc:
            raise NotALog("a file with broken JSON") from exc
        yield doc


def records(body: bytes, key: str, chosen: str | None) -> Iterator[tuple[str, Any]]:
    """(source type, record) for every log record in one bucket object."""
    text = unpack(body).decode("utf-8", "replace").lstrip("\ufeff")
    if not text.strip():
        return
    if text[:4] in ("PAR1", "Obj\x01") or "\x00" in text[:4096]:
        raise NotALog("a file format that holds no plain log lines (use gzip, JSON or text)")
    by_path = next((t for part, t in _BY_PATH if part in f"/{key}"), None)
    kind = chosen or by_path
    if text.lstrip()[0] in "{[":
        for doc in _documents(text):
            yield from _from_json(doc, kind)
        return
    last = None
    for line in text.splitlines():
        if line.strip():
            t = kind or guess_type(line) or last or "generic"
            last = t if t != "generic" else last           # column headers name the type once per file
            yield t, line


def _from_json(doc: Any, kind: str | None) -> Iterator[tuple[str, Any]]:
    if isinstance(doc, list):
        for d in doc:
            yield from _from_json(d, kind)
        return
    if not isinstance(doc, dict):
        return
    inner = doc.get("Records") if isinstance(doc.get("Records"), list) else doc.get("records")
    if isinstance(inner, list):
        for d in inner:
            if isinstance(d, dict):
                yield kind or guess_type(d) or "generic", d
    elif isinstance(doc.get("logEvents"), list) and "logGroup" in doc:
        if doc.get("messageType") != "CONTROL_MESSAGE":    # CloudWatch subscription delivered through Firehose
            for e in doc["logEvents"]:
                msg = as_dict(e).get("message")
                if isinstance(msg, str) and msg.strip():
                    yield kind or guess_type(msg) or "generic", msg.rstrip("\r\n")
    else:
        yield kind or guess_type(doc) or "generic", doc


# -------------------------------------------------------------------------- table rows
def _camel(name: str) -> str:
    """Log Analytics writes ``UserPrincipalName``, Microsoft Graph ``userPrincipalName``: the parsers know the latter."""
    m = re.match(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]+$|[A-Z]", name)
    return m.group(0).lower() + name[m.end():] if m else name


def _opened(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "{[" and value[-1:] in "}]":
        try:
            return safe_loads(value)
        except ValueError:
            return value
    return value


def table_row(table: str, kind: str, row: dict[str, Any]) -> tuple[str, Any]:
    """One Log Analytics row in the form that the parser of the original log expects."""
    row = {k: _opened(v) for k, v in row.items() if not k.startswith("ala_")}
    if table in ("SigninLogs", "AADNonInteractiveUserSignInLogs", "AADServicePrincipalSignInLogs", "AuditLogs",
                 "AADUserRiskEvents"):
        p = {{"iPAddress": "ipAddress"}.get(_camel(k), _camel(k)): v for k, v in row.items()}
        if "AuditLogs" == table:
            p.setdefault("activityDisplayName", row.get("OperationName") or row.get("ActivityDisplayName"))
            p.setdefault("activityDateTime", row.get("TimeGenerated"))
        else:
            p.setdefault("createdDateTime", row.get("TimeGenerated"))
            p["id"] = row.get("OriginalRequestId") or row.get("Id") or row.get("CorrelationId")
            if table == "AADServicePrincipalSignInLogs":
                p.setdefault("userPrincipalName", row.get("ServicePrincipalName"))
            loc = p.get("locationDetails")
            if isinstance(loc, dict):
                p["location"] = loc
            if not isinstance(p.get("status"), dict):
                p["status"] = {"errorCode": row.get("ResultType"), "failureReason": row.get("ResultDescription")}
            if table == "AADUserRiskEvents":
                p.setdefault("riskEventType", row.get("RiskEventType"))
        return kind, p
    if table == "OfficeActivity":
        out = {**row, "CreationTime": row.get("TimeGenerated"), "Id": row.get("OfficeId") or row.get("Id"),
               "Workload": row.get("OfficeWorkload") or row.get("Workload"), "ClientIP": row.get("ClientIP") or row.get("Client_IPAddress")}
        return kind, {k: v for k, v in out.items() if v is not None}
    if table in ("SecurityEvent", "Event", "WindowsEvent"):
        data = row.get("EventData") if isinstance(row.get("EventData"), dict) else {}
        flat = {k: v for k, v in row.items() if k not in ("EventData", "TenantId", "Type", "_ResourceId", "SourceSystem", "MG",
                                                          "ManagementGroupName", "RenderedDescription")}
        return kind, {**flat, **data, "TimeCreated": row.get("TimeGenerated"),
                      "Channel": row.get("Channel") or row.get("EventLog") or "Security"}
    if table == "Syslog":
        pid = f"[{row['ProcessID']}]" if row.get("ProcessID") else ""
        return kind, (f"{row.get('EventTime') or row.get('TimeGenerated')} {row.get('HostName') or row.get('Computer') or '-'} "
                      f"{row.get('ProcessName') or row.get('Facility') or '-'}{pid}: {row.get('SyslogMessage') or ''}")
    if table == "AzureDiagnostics":
        return kind, {**row, "category": row.get("Category"), "resourceId": row.get("ResourceId") or row.get("_ResourceId")}
    if table == "CommonSecurityLog":
        return kind, {**row, "@timestamp": row.get("TimeGenerated"), "message": row.get("Message") or row.get("Activity"),
                      "source.ip": row.get("SourceIP"), "destination.ip": row.get("DestinationIP"),
                      "destination.port": row.get("DestinationPort"), "user.name": row.get("SourceUserName")}
    return kind, row


def ibm_row(data: Any) -> tuple[str, Any]:
    """One IBM Cloud Logs result: the event is the object itself or its ``message``."""
    d = as_dict(data)
    for candidate in (d, _opened(d.get("message")), _opened(as_dict(d.get("event")).get("original") or d.get("text"))):
        if isinstance(candidate, dict):
            kind = guess_type(candidate)
            if kind:
                return kind, candidate
    msg = d.get("message")
    return ("generic", msg) if isinstance(msg, str) and msg.strip() else ("generic", d)
