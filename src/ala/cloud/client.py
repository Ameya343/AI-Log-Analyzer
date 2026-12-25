"""The only way ALA talks to a cloud vendor.

``READ_CALLS`` lists every request ALA can make, per vendor: host, method, path and, where one address serves many
operations, the operation name. All of them read logs or fetch a short-lived token for reading logs. A request that is
not on the list is refused before credentials are attached, so neither a wrong setting, a hostile page link in an
answer nor a bug can turn ALA's cloud credentials into a tool for changing something or for reading anything else.

The one exception in kind is ``subscriptions/start`` of the Microsoft 365 activity feed: Microsoft hands out audit logs
only after this call, and it changes nothing but the feed itself.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

import httpx

from ..ingest import gate
from ..ingest.gate import NotALog
from ..util.jsonutil import safe_loads

REGION = r"[a-z]{2,8}(?:-[a-z0-9]{1,16}){1,4}"


@dataclass(frozen=True)
class Call:
    method: str
    host: str
    path: str
    operation: str = ""              # X-Amz-Target, Action or x-acs-action
    content: str = "json"            # json | xml | stream | object

    def allows(self, method: str, host: str, path: str, operation: str) -> bool:
        return (method == self.method and re.fullmatch(self.host, host) is not None
                and re.fullmatch(self.path, path) is not None and operation == self.operation)


_AWS = r"amazonaws\.com(?:\.cn)?"
_GUID = r"[0-9a-fA-F-]{36}"
_ID = r"[A-Za-z0-9._%:-]{1,200}"
READ_CALLS: dict[str, tuple[Call, ...]] = {
    "aws": (
        Call("POST", rf"sts\.{REGION}\.{_AWS}", "/", "AssumeRole", "any"),
        Call("POST", rf"cloudtrail\.{REGION}\.{_AWS}", "/",
             "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents"),
        Call("POST", rf"logs\.{REGION}\.{_AWS}", "/", "Logs_20140328.FilterLogEvents"),
        Call("GET", rf"guardduty\.{REGION}\.{_AWS}", "/detector"),
        Call("POST", rf"guardduty\.{REGION}\.{_AWS}", r"/detector/[0-9a-f]{32}/findings(?:/get)?"),
        Call("POST", rf"securityhub\.{REGION}\.{_AWS}", "/findings"),
        Call("GET", rf"s3\.{REGION}\.{_AWS}", r"/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", "ListObjectsV2", "xml"),
        Call("GET", rf"s3\.{REGION}\.{_AWS}", r"/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/.{1,3000}", "GetObject", "object"),
    ),
    "azure": (
        Call("POST", r"login\.(?:microsoftonline\.com|microsoftonline\.us|partner\.microsoftonline\.cn)",
             rf"/{_GUID}/oauth2/v2\.0/token"),
        Call("GET", r"(?:graph\.microsoft\.com|graph\.microsoft\.us|microsoftgraph\.chinacloudapi\.cn)",
             r"/v1\.0/(?:auditLogs/(?:signIns|directoryAudits)|identityProtection/riskDetections|security/alerts_v2)"),
        Call("GET", r"management\.(?:azure\.com|usgovcloudapi\.net|chinacloudapi\.cn)",
             rf"/subscriptions/{_GUID}/providers/(?i:microsoft\.insights)/eventtypes/management/values"),
        Call("POST", r"manage(?:-gcc)?\.office\.com|manage\.office365\.us",
             rf"/api/v1(?:\.0)?/{_GUID}/activity/feed/subscriptions/start"),
        Call("GET", r"manage(?:-gcc)?\.office\.com|manage\.office365\.us",
             rf"/api/v1(?:\.0)?/{_GUID}/activity/feed/(?:subscriptions/content|audit/[A-Za-z0-9$_.%=-]{{1,400}})"),
        Call("POST", r"api\.loganalytics\.(?:azure\.com|us|azure\.cn)", rf"/v1/workspaces/{_GUID}/query"),
    ),
    "gcp": (
        Call("POST", r"oauth2\.googleapis\.com", "/token"),
        Call("POST", r"logging\.googleapis\.com", "/v2/entries:list"),
        Call("GET", r"securitycenter\.googleapis\.com", r"/v2/organizations/\d{1,20}/sources/-/findings"),
        Call("GET", r"admin\.googleapis\.com", r"/admin/reports/v1/activity/users/all/applications/[a-z_]{2,40}"),
    ),
    "oci": (
        Call("GET", rf"audit\.{REGION}\.oraclecloud\.com", "/20190901/auditEvents"),
        Call("POST", rf"logging\.{REGION}\.oci\.oraclecloud\.com", "/20190909/search"),
    ),
    "alibaba": (
        Call("POST", rf"actiontrail\.{REGION}\.aliyuncs\.com", "/", "LookupEvents"),
        Call("POST", rf"tds\.(?:{REGION}\.)?aliyuncs\.com", "/", "DescribeSuspEvents"),
    ),
    "ibm": (
        Call("POST", r"iam\.cloud\.ibm\.com", "/identity/token"),
        Call("POST", rf"{_GUID}\.api\.{REGION}\.logs\.cloud\.ibm\.com", "/v1/query", content="stream"),
    ),
    "okta": (
        Call("GET", r"[a-z0-9][a-z0-9-]{0,62}\.(?:(?:okta|oktapreview|okta-emea|okta-gov)\.com|okta\.mil)", "/api/v1/logs"),
    ),
    "github": (
        Call("GET", r"api\.github\.com|api\.[a-z0-9][a-z0-9-]{0,62}\.ghe\.com",
             r"/(?:orgs|enterprises)/[A-Za-z0-9][A-Za-z0-9-]{0,99}/audit-log"),
    ),
}
_CONTENT = {"json": ("json", "text/plain", "octet-stream"), "xml": ("xml",), "stream": ("event-stream", "json"),
            "any": ("json", "xml")}
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{1,79}")
THROTTLE_CODES = {"ThrottlingException", "Throttling", "Throttling.User", "TooManyRequestsException", "SlowDown",
                  "RequestLimitExceeded", "LimitExceededException", "AF429", "TooManyRequests"}
# What each vendor calls "your page link is too old"; the window is then read again from its start
STALE_PAGE_CODES = {"InvalidNextTokenException", "InvalidNextToken", "InvalidPageTokenException", "InvalidArgument",
                    "InvalidParameterException", "InvalidInputException", "INVALID_ARGUMENT", "Directory_ExpiredPageToken"}


class CloudError(RuntimeError):
    """A vendor said no. Carries the status and the vendor's short error code, never the answer itself."""

    def __init__(self, status: int, code: str = "", *, retry_after: float | None = None) -> None:
        self.status, self.code, self.retry_after = status, code, retry_after
        what = {401: "the credentials were rejected", 403: "no permission", 404: "not found",
                429: "too many requests; ALA waits and tries again"}.get(status, "the service refused the request")
        super().__init__(f"HTTP {status}{f' {code}' if code else ''}: {what}")

    @property
    def throttled(self) -> bool:
        return self.status == 429 or self.code in THROTTLE_CODES or self.status == 503


@dataclass
class Answer:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        try:
            return safe_loads(self.body.decode("utf-8", "replace") or "null", max_bytes=gate.MAX_RESPONSE_BYTES)
        except ValueError as exc:
            raise NotALog("the answer is not JSON") from exc

    def object(self) -> dict[str, Any]:
        doc = self.json()
        if not isinstance(doc, dict):
            raise NotALog("the answer is not the expected list of logs")
        return doc


def error_code(body: bytes) -> str:
    """The vendor's short error code out of an error answer (JSON or XML), and nothing else of it."""
    text = body[:20_000].decode("utf-8", "replace")
    m = re.search(r"<Code>([^<]{1,80})</Code>", text)
    found: Any = m.group(1) if m else ""
    if not found:
        try:
            doc = safe_loads(text)
        except ValueError:
            return ""
        doc = doc[0] if isinstance(doc, list) and doc else doc
        if isinstance(doc, dict):
            err = doc.get("error") if isinstance(doc.get("error"), dict) else doc
            errs = doc.get("errors")
            first = errs[0] if isinstance(errs, list) and errs and isinstance(errs[0], dict) else {}
            found = (doc.get("__type") or err.get("status") or err.get("code") or err.get("Code") or doc.get("errorCode")
                     or first.get("code") or (doc.get("error") if isinstance(doc.get("error"), str) else ""))
            if isinstance(found, str):
                found = found.rsplit("#", 1)[-1]
    return found if isinstance(found, str) and _CODE.fullmatch(found) else ""


def retry_after(headers: Mapping[str, str], now: Callable[[], float] = time.time) -> float | None:
    v = headers.get("retry-after") or ""
    try:
        if v.strip().isdigit():
            return min(3600.0, float(v))
        if v:
            return max(1.0, min(3600.0, parsedate_to_datetime(v).timestamp() - now()))
        reset = headers.get("x-rate-limit-reset") or headers.get("x-ratelimit-reset") or ""      # Okta, GitHub
        return max(1.0, min(3600.0, float(reset) - now())) if reset.strip().isdigit() else None
    except (ValueError, TypeError, OverflowError):
        return None


class CloudClient:
    def __init__(self, vendor: str, transport: httpx.BaseTransport | None = None, *, timeout: float = 30.0) -> None:
        self.vendor, self.calls = vendor, READ_CALLS[vendor]
        if transport is None:                             # never an unguarded connection, also outside the GUI path
            from ..security.netguard import pinned_transport
            transport = pinned_transport(allow_private=False)
        self.http = httpx.Client(transport=transport, timeout=timeout, headers={"user-agent": "ala-log-reader"},
                                 trust_env=False)

    def find(self, method: str, url: str, operation: str = "") -> Call:
        try:
            parts = urlsplit(url)
            host, port = parts.hostname or "", parts.port
        except ValueError as exc:
            raise NotALog("not a valid address") from exc
        plain = "/../" not in f"{parts.path}/" and "\\" not in url and not any(ord(c) <= 32 or ord(c) == 127 for c in url)
        if parts.scheme == "https" and port in (None, 443) and "@" not in parts.netloc and not parts.fragment and plain:
            for call in self.calls:
                if call.allows(method, host, parts.path or "/", operation):
                    return call
        raise NotALog(f"ALA does not make this request ({method} {host[:80]}): it is not one of the log-reading calls "
                      f"for {self.vendor}")

    def request(self, method: str, url: str, *, operation: str = "", body: bytes = b"",
                headers: dict[str, str] | None = None,
                sign: Callable[[str, str, dict[str, str], bytes], dict[str, str]] | None = None) -> Answer:
        """Check, sign, send, and read a bounded answer. ``sign`` runs only for a request on the list."""
        call = self.find(method, url, operation)
        out = dict(headers or {})
        if sign:
            out = sign(method, url, out, body)
        with self.http.stream(method, url, content=body or None, headers=out) as r:
            if r.is_redirect:
                raise NotALog("the service redirected the request; redirects are not followed")
            limit = gate.MAX_RESPONSE_BYTES if r.is_success else 65_536
            size, parts = 0, []
            for chunk in r.iter_bytes():                  # after decompression, so a gzip bomb stops here too
                size += len(chunk)
                if size > limit:
                    if r.is_success:
                        raise NotALog("the answer is larger than any page of logs")
                    break
                parts.append(chunk)
            data = b"".join(parts)
            if not r.is_success:
                raise CloudError(r.status_code, error_code(data), retry_after=retry_after(r.headers))
            ct = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
            if data and ct and call.content != "object" and not any(t in ct for t in _CONTENT[call.content]):
                raise NotALog(f"the service answered with {ct[:60]!r} instead of log records")
            return Answer(r.status_code, r.headers, data)

    def close(self) -> None:
        self.http.close()
