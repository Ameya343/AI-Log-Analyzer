"""Connections that fetch logs from cloud vendors: AWS, Azure / Entra ID / Microsoft 365, Google Cloud and Workspace,
Oracle, Alibaba, IBM, Okta and GitHub.

One connection covers one account (tenant, organisation) and reads several *feeds*, for example CloudTrail and GuardDuty.
Every feed keeps its own position, so a feed without permission or in a vendor outage never holds up the others: it is
reported on the Health page and tried again later.

Reading by time window: cloud vendors deliver events late and out of order. Each window therefore starts a little before
the end of the last one, and events that were already read are recognised by their vendor ID. The position moves only
after the engine has processed the records (see ``ingest.connectors``).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterator
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import httpx

from ..config import ConnectorConfig
from ..ingest.connectors import Connector
from ..ingest.gate import NotALog
from ..parsers.base import RawRecord, as_dict
from ..parsers.cloud_auto import guess_type
from ..util.jsonutil import safe_loads
from ..util.timeutil import parse_time
from . import objects
from .auth import (AwsKeys, CloudAuthError, GoogleKey, TokenCache, load_rsa_key, sign_alibaba, sign_aws, sign_oci)
from .client import STALE_PAGE_CODES, Answer, CloudClient, CloudError

log = logging.getLogger("ala.cloud")
Record = tuple[str, Any, "str | None"]                     # source type, payload, vendor's ID
MAX_SEEN = 20_000


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def words(value: Any, limit: int = 100) -> list[str]:
    """A comma- or line-separated setting."""
    return [w for w in (p.strip() for p in re.split(r"[,\n;]+", str(value or ""))) if w][:limit]


def _short(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


@dataclass
class Feed:
    """One log of one service, with its reading rhythm."""

    name: str
    label: str
    pull: Callable[[Feed, dict[str, Any], int], tuple[list[Record], dict[str, Any], bool]]
    needs: str = ""                  # permission to name when the vendor answers 403
    every: float = 60.0              # pause between reads once everything is read
    gap: float = 1.0                 # pause between reads while more is waiting (the vendor's rate limit)
    lag: float = 60.0                # newest events are left for the next read: they may still be incomplete
    overlap: float = 900.0           # how far behind the last position each window starts
    window: float = 3600.0           # longest window
    pages: int = 10                  # pages per read
    page: Callable[[float, float, str | None], tuple[list[Record], str | None]] | None = None
    next_at: float = 0.0
    failures: int = 0
    failing_since: float = 0.0
    problem: str | None = None
    options: dict[str, Any] = field(default_factory=dict)


class CloudConnector(Connector):
    vendor = ""
    kind = "cloud"

    def __init__(self, cfg: ConnectorConfig, store: Any, resolve: Any = None,
                 transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(cfg, store, resolve)
        self.p = cfg.params
        self.client = CloudClient(self.vendor, transport, timeout=float(self.p.get("timeout", 30)))
        self.clock: Callable[[], float] = time.time
        self.lookback = max(60, min(30 * 86400, int(self.p.get("initial_lookback_s") or 3600)))
        self._turn = 0
        try:
            self.feeds = self.build()
        except (CloudAuthError, NotALog, ValueError):
            self.client.close()
            raise
        if not self.feeds:
            self.client.close()
            raise NotALog("choose at least one log to read")
        names = [f.name for f in self.feeds]
        if len(set(names)) != len(names):
            raise NotALog("the same log is named twice")

    # ------------------------------------------------------------------ to implement
    def build(self) -> list[Feed]:
        raise NotImplementedError

    # -------------------------------------------------------------------- settings
    def secret(self, name: str, label: str) -> str:
        v = self.resolve(self.p[name]) if self.p.get(name) else None
        if not v:
            raise NotALog(f"{label} is missing")
        return str(v).strip()

    def on(self, name: str, default: bool = False) -> bool:
        return bool(self.p.get(name, default))

    def text(self, name: str, pattern: str, label: str, *, required: bool = True, default: str = "") -> str:
        v = str(self.p.get(name) or default).strip()
        if not v and not required:
            return ""
        if not re.fullmatch(pattern, v):
            raise NotALog(f"{label} is not valid")
        return v

    def many(self, name: str, pattern: str, label: str, limit: int = 100) -> list[str]:
        out = list(dict.fromkeys(words(self.p.get(name), limit + 1)))
        if len(out) > limit:
            raise NotALog(f"{label}: at most {limit}")
        for v in out:
            if not re.fullmatch(pattern, v):
                raise NotALog(f"{label}: {v[:60]!r} is not valid")
        return out

    # --------------------------------------------------------------------- polling
    def poll(self, limit: int = 2000) -> list[RawRecord]:
        now = self.clock()
        state: dict[str, Any] = dict(self.checkpoint or {})
        out: list[RawRecord] = []
        changed = False
        order = self.feeds[self._turn:] + self.feeds[:self._turn]          # no feed can starve the ones after it
        self._turn = (self._turn + 1) % len(self.feeds)
        for f in order:
            if now < f.next_at or len(out) >= limit:
                continue
            if f.name not in state:                                       # fixed now: a failing first read must not move it
                state[f.name], changed = {"from": now - self.lookback}, True
            try:
                records, new, more = f.pull(f, dict(state.get(f.name) or {}), limit - len(out))
            except Exception as exc:  # noqa: BLE001 - one feed must not stop the others
                self._failed(f, exc, now)
                continue
            f.failures, f.problem = 0, None
            f.next_at = now + (f.gap if more else f.every)
            if new != state.get(f.name):
                state[f.name], changed = new, True
            out += [self.rec(payload, st, rid[:512] if rid else None) for st, payload, rid in records]
        if changed:
            self._staged = state
        return out

    def _failed(self, f: Feed, exc: Exception, now: float) -> None:
        f.failures += 1
        if f.failures == 1:
            f.failing_since = now
        wait = min(900.0, 30.0 * 2 ** min(f.failures, 5))
        if isinstance(exc, CloudError) and exc.throttled:
            wait = max(exc.retry_after or 0.0, min(wait, 120.0))
            f.next_at = now + wait
            if now - f.failing_since < 3600:                               # being asked to slow down is not a fault
                return
        f.next_at = now + wait
        why = explain(exc)
        if isinstance(exc, CloudError) and exc.status in (401, 403) and f.needs:
            why += f". This log needs {f.needs}"
        if why != f.problem:
            f.problem = why
            self.problem(f"{f.label}: {why}")
            log.warning("connector %s, %s: %s", self.cfg.id, f.label, why)

    def check(self) -> list[dict[str, Any]]:
        """One small read of every feed, for "Test connection". Nothing is stored and no position moves."""
        out = []
        for f in self.feeds:
            try:
                records, _, _ = f.pull(f, {}, 1)
                out.append({"feed": f.label, "ok": True, "message": f"readable, {len(records)} record(s) in the first page"
                            if records else "readable, nothing new"})
            except Exception as exc:  # noqa: BLE001
                why = explain(exc)
                if isinstance(exc, CloudError) and exc.status in (401, 403) and f.needs:
                    why += f". This log needs {f.needs}"
                out.append({"feed": f.label, "ok": False, "message": why})
        return out

    def by_window(self, f: Feed, st: dict[str, Any], limit: int) -> tuple[list[Record], dict[str, Any], bool]:
        """Read ``f.page`` window after window. State: ``done`` (end of the last complete window), ``win`` and ``next``
        (window in progress), ``seen`` ([window end, [short IDs]])."""
        now, seen = self.clock() - f.lag, [s for s in st.get("seen") or [] if isinstance(s, list) and len(s) == 2]
        if st.get("win"):
            start, end = float(st["win"][0]), float(st["win"][1])
        else:
            done = float(st["done"]) if st.get("done") is not None else None
            start = float(st.get("from") or now - self.lookback) if done is None else done - f.overlap
            end = min(now, (start if done is None else done) + f.window)
            if end <= (start if done is None else done):
                return [], st, False
        known = {i for _, ids in seen for i in ids}
        fresh: list[str] = []
        out: list[Record] = []
        token = st.get("next")
        for _ in range(f.pages):
            try:
                records, following = f.page(start, end, token)             # type: ignore[misc]
            except (CloudError, httpx.HTTPError) as exc:
                if out:                                                    # keep what was read; the next read meets the error
                    return out, {**st, "win": [start, end], "next": token, "seen": _add_seen(seen, end, fresh)}, True
                if token and isinstance(exc, CloudError) and exc.status == 400 and (
                        exc.code in STALE_PAGE_CODES or not exc.code):
                    log.info("connector %s, %s: page link expired, window is read again", self.cfg.id, f.label)
                    return out, {**st, "win": [start, end], "next": None, "seen": _add_seen(seen, end, fresh)}, True
                raise
            for st_type, payload, rid in records:
                key = _short(rid) if rid else None
                if key and key in known:
                    continue
                if key:
                    known.add(key)
                    fresh.append(key)
                out.append((st_type, payload, rid))
            if following and following == token:
                raise NotALog("the service repeats the same page")
            token = following
            if not token or len(out) >= limit:
                break
        seen = _add_seen(seen, end, fresh)
        if token:
            return out, {**{k: st[k] for k in ("done", "from") if k in st}, "win": [start, end], "next": token, "seen": seen}, True
        keep = end - f.overlap
        return out, {"done": end, "seen": [s for s in seen if s[0] > keep]}, end < now - 1

    def close(self) -> None:
        self.client.close()


def _add_seen(seen: list[list[Any]], end: float, fresh: list[str]) -> list[list[Any]]:
    if not fresh:
        return seen
    if seen and seen[-1][0] == end:
        seen = [*seen[:-1], [end, seen[-1][1] + fresh]]
    else:
        seen = [*seen, [end, fresh]]
    while len(seen) > 1 and sum(len(s[1]) for s in seen) > MAX_SEEN:
        seen = seen[1:]
    return seen


def explain(exc: Exception) -> str:
    """A reason for people. Vendor answers, addresses with parameters and credentials never appear in it."""
    if isinstance(exc, (CloudError, CloudAuthError, NotALog)):
        return str(exc)[:300]
    if isinstance(exc, httpx.ConnectError):
        text = str(exc)
        return "blocked: " + text.split("blocked:", 1)[1].strip()[:150] if "blocked:" in text else "cannot connect"
    if isinstance(exc, httpx.TimeoutException):
        return "the service did not answer in time"
    if isinstance(exc, httpx.HTTPError):
        return "the connection failed"
    return f"unexpected answer ({type(exc).__name__})"


def items(doc: dict[str, Any], key: str) -> list[dict[str, Any]]:
    v = doc.get(key)
    if v is None:
        return []
    if not isinstance(v, list):
        raise NotALog("the answer is not the expected list of logs")
    return [x for x in v if isinstance(x, dict)]


def token_text(value: Any, limit: int = 8192) -> str | None:
    """A page position goes back to the vendor in the next request, so it must be one bounded piece of text."""
    if value in (None, ""):
        return None
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise NotALog("the service returned an invalid page position")
    return value


def link_next(headers: Any) -> str | None:
    for part in str(headers.get("link") or "")[:16384].split(","):
        m = re.match(r'\s*<([^>]{1,8000})>\s*;.*rel="?next"?', part)
        if m:
            return token_text(m.group(1))
    return None


# ----------------------------------------------------------------------------------- AWS
AWS_REGION = r"(?:us|us-gov|ca|mx|sa|eu|eusc|me|il|af|ap|cn)(?:-[a-z]+)+-\d{1,2}"
_GLOBAL_TRAIL = (("us-gov-", "us-gov-west-1"), ("cn-", "cn-north-1"), ("eusc-", "eusc-de-east-1"), ("", "us-east-1"))


class AwsConnector(CloudConnector):
    vendor = kind = "aws"

    def build(self) -> list[Feed]:
        self.regions = self.many("regions", AWS_REGION, "Regions", 40)
        if not self.regions:
            raise NotALog("name at least one AWS region, for example eu-west-1")
        self.static = AwsKeys(self.secret("access_key_id", "Access key ID"),
                              self.secret("secret_access_key", "Secret access key"),
                              str(self.resolve(self.p["session_token"])) if self.p.get("session_token") else None)
        if not re.fullmatch(r"[A-Z0-9]{16,128}", self.static.access_key):
            raise NotALog("the access key ID is not valid")
        self.role = self.text("role_arn", r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]{1,512}", "Role ARN", required=False)
        self.external_id = self.text("external_id", r"[\w+=,.@:/-]{2,1224}", "External ID", required=False)
        self._assumed: AwsKeys | None = None
        self._detectors: dict[str, str] = {}
        feeds: list[Feed] = []
        if self.on("cloudtrail", True):
            home = next(r for prefix, r in _GLOBAL_TRAIL if self.regions[0].startswith(prefix))
            for r in dict.fromkeys([*self.regions, home]):                 # IAM and sign-in events live in one region only
                feeds.append(Feed(f"cloudtrail:{r}", f"CloudTrail ({r})", self.by_window, "cloudtrail:LookupEvents",
                                  gap=1.0, pages=2, page=lambda a, b, t, r=r: self._trail(r, a, b, t)))
        for r in self.regions:
            if self.on("guardduty"):
                feeds.append(Feed(f"guardduty:{r}", f"GuardDuty ({r})", self.by_window,
                                  "guardduty:ListDetectors, ListFindings and GetFindings", every=120, window=7 * 86400,
                                  overlap=600, page=lambda a, b, t, r=r: self._guardduty(r, a, b, t)))
            if self.on("securityhub"):
                feeds.append(Feed(f"securityhub:{r}", f"Security Hub ({r})", self.by_window, "securityhub:GetFindings",
                                  every=120, gap=2, window=7 * 86400, overlap=600,
                                  page=lambda a, b, t, r=r: self._hub(r, a, b, t)))
        for entry in words(self.p.get("log_groups")):
            m = re.fullmatch(r"([\w./#-]{1,512})(?:@(" + AWS_REGION + r"))?(?:\s*=\s*(\w{1,40}))?", entry)
            if not m:
                raise NotALog(f"CloudWatch log group {entry[:60]!r} is not valid: write name, name@region or name=source type")
            group, region, st = m.group(1), m.group(2) or self.regions[0], source_type(m.group(3))
            feeds.append(Feed(f"cloudwatch:{region}:{group}", f"CloudWatch {group}", self.by_window, "logs:FilterLogEvents",
                              every=30, lag=20, overlap=300,
                              page=lambda a, b, t, g=group, r=region, s=st: self._watch(r, g, s, a, b, t)))
        for entry in words(self.p.get("s3_locations")):
            m = re.fullmatch(r"(?:s3://)?([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?:/([\w!.*'()/=+:-]{0,900}))?(?:@(" + AWS_REGION +
                             r"))?(?:\s*=\s*(\w{1,40}))?", entry)
            if not m or ".." in entry:
                raise NotALog(f"bucket {entry[:60]!r} is not valid: write bucket/prefix, optionally @region and =source type")
            bucket, prefix, region, st = m.group(1), m.group(2) or "", m.group(3) or self.regions[0], source_type(m.group(4))
            feeds.append(Feed(f"s3:{bucket}/{prefix}", f"Bucket {bucket}/{prefix}", self._bucket,
                              "s3:ListBucket and s3:GetObject (and kms:Decrypt for an encrypted bucket)",
                              options={"bucket": bucket, "prefix": prefix, "region": region, "type": st}))
        return feeds

    # ------------------------------------------------------------------- credentials
    def keys(self) -> AwsKeys:
        if not self.role:
            return self.static
        if self._assumed is None or (self._assumed.expires or 0) - 300 < self.clock():
            region = self.regions[0]
            form = {"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": self.role, "RoleSessionName": "ala-log-reader",
                    "DurationSeconds": "3600", **({"ExternalId": self.external_id} if self.external_id else {})}
            a = self._send(region, "sts", "AssumeRole", urlencode(form).encode(), "application/x-www-form-urlencoded",
                           self.static, headers={"accept": "application/json"})
            self._assumed = parse_assumed(a, self.clock())
        return self._assumed

    def _host(self, service: str, region: str) -> str:
        return f"https://{service}.{region}.amazonaws.com{'.cn' if region.startswith('cn-') else ''}"

    def _send(self, region: str, service: str, operation: str, body: bytes, content_type: str, keys: AwsKeys, *,
              path: str = "/", method: str = "POST", headers: dict[str, str] | None = None) -> Answer:
        h = {**(headers or {}), **({"content-type": content_type} if body else {})}
        return self.client.request(
            method, self._host(service, region) + path, operation=operation, body=body, headers=h,
            sign=lambda m, u, hd, b: sign_aws(m, u, hd, b, keys, region=region, service=service))

    def _json(self, region: str, service: str, target: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._send(region, service, target, json.dumps(body).encode(), "application/x-amz-json-1.1", self.keys(),
                          headers={"x-amz-target": target}).object()

    # ------------------------------------------------------------------------- feeds
    def _trail(self, region: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        doc = self._json(region, "cloudtrail", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents",
                         {"StartTime": int(start), "EndTime": int(end), "MaxResults": 50,
                          **({"NextToken": token} if token else {})})
        out: list[Record] = []
        for e in items(doc, "Events"):
            try:
                ev = safe_loads(e["CloudTrailEvent"])
            except (KeyError, TypeError, ValueError):
                self.refuse("not a CloudTrail event")
                continue
            if isinstance(ev, dict):
                out.append(("aws_cloudtrail", ev, str(e.get("EventId") or ev.get("eventID") or "") or None))
        return out, token_text(doc.get("NextToken"))

    def _watch(self, region: str, group: str, st: str | None, start: float, end: float,
               token: str | None) -> tuple[list[Record], str | None]:
        doc = self._json(region, "logs", "Logs_20140328.FilterLogEvents",
                         {"logGroupName": group, "startTime": int(start * 1000), "endTime": int(end * 1000), "limit": 2000,
                          **({"nextToken": token} if token else {})})
        out = []
        for e in items(doc, "events"):
            msg = e.get("message")
            if isinstance(msg, str) and msg.strip():
                out.append((st or guess_type(msg) or "generic", msg.rstrip("\r\n"), str(e.get("eventId") or "") or None))
        return out, token_text(doc.get("nextToken"))

    def _guardduty(self, region: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        keys = self.keys()
        if region not in self._detectors:
            doc = self._send(region, "guardduty", "", b"", "", keys, path="/detector", method="GET").object()
            ids = [d for d in doc.get("detectorIds") or [] if isinstance(d, str) and re.fullmatch(r"[0-9a-f]{32}", d)]
            if not ids:
                raise CloudAuthError(f"GuardDuty is not switched on in {region}")
            self._detectors[region] = ids[0]
        path = f"/detector/{self._detectors[region]}/findings"
        body = {"findingCriteria": {"criterion": {"updatedAt": {"greaterThanOrEqual": int(start * 1000),
                                                                "lessThan": int(end * 1000)}}}, "maxResults": 50,
                "sortCriteria": {"attributeName": "updatedAt", "orderBy": "ASC"}, **({"nextToken": token} if token else {})}
        found = self._send(region, "guardduty", "", json.dumps(body).encode(), "application/json", keys, path=path).object()
        wanted = [i for i in found.get("findingIds") or [] if isinstance(i, str)][:50]
        following = token_text(found.get("nextToken"))
        if not wanted:
            return [], following
        full = self._send(region, "guardduty", "", json.dumps({"findingIds": wanted}).encode(), "application/json", keys,
                          path=f"{path}/get").object()
        return [("aws_guardduty", x, f"{x.get('id')}|{x.get('updatedAt')}") for x in items(full, "findings")], following

    def _hub(self, region: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        body = {"Filters": {"UpdatedAt": [{"Start": iso(start), "End": iso(end)}],
                            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]}, "MaxResults": 100,
                "SortCriteria": [{"Field": "UpdatedAt", "SortOrder": "asc"}], **({"NextToken": token} if token else {})}
        doc = self._send(region, "securityhub", "", json.dumps(body).encode(), "application/json", self.keys(),
                         path="/findings").object()
        return [("aws_securityhub", x, f"{x.get('Id')}|{x.get('UpdatedAt')}") for x in items(doc, "Findings")], \
            token_text(doc.get("NextToken"))

    # --------------------------------------------------------------------- log buckets
    def _s3(self, o: dict[str, Any], operation: str, path: str) -> Answer:
        return self._send(o["region"], "s3", operation, b"", "", self.keys(), path=path, method="GET")

    def _list(self, o: dict[str, Any], prefix: str, *, after: str = "", delimiter: bool = False,
              token: str | None = None) -> objects.Listing:
        q = {"list-type": "2", "prefix": prefix, "max-keys": "1000", **({"delimiter": "/"} if delimiter else {}),
             **({"continuation-token": token} if token else {"start-after": after} if after else {})}
        query = "&".join(f"{k}={quote(v, safe='-_.~')}" for k, v in sorted(q.items()))
        return objects.parse_listing(self._s3(o, "ListObjectsV2", f"/{o['bucket']}?{query}").body)

    def _bucket(self, f: Feed, st: dict[str, Any], limit: int) -> tuple[list[Record], dict[str, Any], bool]:
        """Date-ordered log buckets: finds the folders that hold log files, then reads each folder's new files."""
        o, now = f.options, self.clock()
        first = float(st.get("from") or now - self.lookback)
        leaves: dict[str, Any] = {k: dict(v) for k, v in (st.get("leaves") or {}).items()}
        if now - float(st.get("scanned") or 0) > 600:
            for leaf in objects.find_leaves(lambda p, t: self._list(o, p, delimiter=True, token=t), o["prefix"]):
                leaves.setdefault(leaf, {})
            st = {**st, "scanned": now}
        waiting: list[tuple[float, str, str, int]] = []
        error: Exception | None = None
        for leaf, pos in leaves.items():
            try:
                waiting += self._new_files(f, leaf, pos, first)
            except (CloudError, httpx.HTTPError) as exc:                   # the other folders can still be read
                error = error or exc
        if error and not waiting:
            raise error
        waiting.sort()
        out: list[Record] = []
        done = 0
        for modified, key, leaf, size in waiting:
            if len(out) >= limit or done >= 50:
                break
            done += 1
            pos = leaves[leaf]
            if size > objects.MAX_OBJECT:
                self.refuse("a log file larger than 128 MB")
            else:
                try:
                    a = self._s3(o, "GetObject", f"/{o['bucket']}/{quote(key, safe='/-_.~')}")
                except (CloudError, httpx.HTTPError):
                    if done == 1:
                        raise
                    break                                                  # keep what was read; the next read meets the error
                try:
                    out += [(t, p, None) for t, p in objects.records(a.body, key, o["type"])]
                except NotALog as exc:
                    self.refuse(str(exc))
            pos["mod"] = max(float(pos.get("mod") or 0), modified)
            pos["seen"] = [s for s in [*(pos.get("seen") or []), [modified, _short(key)]] if s[0] > pos["mod"] - 3700][-MAX_SEEN:]
        return out, {**st, "leaves": leaves}, error is not None or done < len(waiting)

    def _new_files(self, f: Feed, leaf: str, pos: dict[str, Any], first: float) -> list[tuple[float, str, str, int]]:
        o, since = f.options, float(pos.get("mod") or first)
        known = {h for _, h in pos.get("seen") or []}
        out: list[tuple[float, str, str, int]] = []
        token, after = None, objects.start_after(leaf, pos.get("head"), since - 86400)
        for _ in range(20):
            page = self._list(o, leaf, after=after, token=token)
            if pos.get("head") is None and page.keys:
                pos["head"] = objects.date_head(leaf, page.keys[0].key)
            out += [(k.modified, k.key, leaf, k.size) for k in page.keys
                    if k.modified > since - (3600 if pos.get("mod") else 0) and _short(k.key) not in known
                    and not objects.not_a_log(k.key) and k.size > 0]
            token = page.token
            if not token:
                return out
        self.problem(f"{f.label}: more than 20,000 files in {leaf or 'the bucket'}; point the source at a dated folder")
        return out


def parse_assumed(answer: Answer, now: float) -> AwsKeys:
    text = answer.body.decode("utf-8", "replace")
    got: dict[str, Any] = {}
    if text.lstrip().startswith("{"):
        doc = as_dict(answer.json())
        got = as_dict(as_dict(as_dict(doc.get("AssumeRoleResponse")).get("AssumeRoleResult")).get("Credentials"))
    else:
        for name in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
            m = re.search(rf"<{name}>([^<]+)</{name}>", text)
            got[name] = m.group(1).strip() if m else None
    if not all(isinstance(got.get(k), str) and got[k] for k in ("AccessKeyId", "SecretAccessKey", "SessionToken")):
        raise CloudAuthError("AWS gave no temporary credentials for the role")
    return AwsKeys(got["AccessKeyId"], got["SecretAccessKey"], got["SessionToken"], now + 3500)


def source_type(value: str | None) -> str | None:
    from ..parsers import known_source_types
    if value and value.lower() not in known_source_types():
        raise NotALog(f"{value[:40]!r} is not a source type that ALA knows")
    return value.lower() if value else None


# --------------------------------------------------------------------- Microsoft clouds
MS_CLOUDS = {
    "public": {"login": "login.microsoftonline.com", "graph": "graph.microsoft.com", "arm": "management.azure.com",
               "arm_scope": "https://management.azure.com/.default", "o365": "manage.office.com",
               "logs": "api.loganalytics.azure.com", "logs_scope": "https://api.loganalytics.io/.default"},
    "us_government": {"login": "login.microsoftonline.us", "graph": "graph.microsoft.us", "arm": "management.usgovcloudapi.net",
                      "arm_scope": "https://management.usgovcloudapi.net/.default", "o365": "manage.office365.us",
                      "logs": "api.loganalytics.us", "logs_scope": "https://api.loganalytics.us/.default"},
    "china": {"login": "login.partner.microsoftonline.cn", "graph": "microsoftgraph.chinacloudapi.cn",
              "arm": "management.chinacloudapi.cn", "arm_scope": "https://management.chinacloudapi.cn/.default", "o365": "",
              "logs": "api.loganalytics.azure.cn", "logs_scope": "https://api.loganalytics.azure.cn/.default"},
}
GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
# Log Analytics tables that hold logs, and the parser for their rows. The query is built here; no setting reaches it.
LOG_TABLES = {"SigninLogs": "azure", "AADNonInteractiveUserSignInLogs": "azure", "AADServicePrincipalSignInLogs": "azure",
              "AuditLogs": "azure", "AzureActivity": "azure", "AzureDiagnostics": "azure_resource",
              "StorageBlobLogs": "azure_resource", "AZKVAuditLogs": "azure_resource", "SecurityEvent": "windows",
              "WindowsEvent": "windows", "Syslog": "syslog", "OfficeActivity": "m365", "AADUserRiskEvents": "entra_risk",
              "SecurityAlert": "ms_defender", "CommonSecurityLog": "generic", "W3CIISLog": "generic", "Event": "windows"}


class AzureConnector(CloudConnector):
    vendor = kind = "azure"

    def build(self) -> list[Feed]:
        p = self.p
        self.cloud = MS_CLOUDS.get(str(p.get("cloud") or "public"))
        if self.cloud is None:
            raise NotALog("unknown Microsoft cloud")
        self.tenant_id = self.text("tenant_id", GUID, "Tenant ID")
        self.client_id = self.text("client_id", GUID, "Application (client) ID")
        self.client_secret = self.secret("client_secret", "Client secret")
        self.tokens = TokenCache(self._token, lambda: self.clock())
        feeds: list[Feed] = []

        def graph(name: str, label: str, path: str, when: str, st: str, needs: str, **kw: Any) -> None:
            feeds.append(Feed(name, label, self.by_window, needs, page=lambda a, b, t: self._graph(path, when, st, a, b, t),
                              **{"overlap": 1800, "window": 6 * 3600, **kw}))
        if self.on("signins", True):
            graph("signins", "Entra ID sign-ins", "auditLogs/signIns", "createdDateTime", "azure_signin", "AuditLog.Read.All "
                  "(and an Entra ID P1 licence)")
        if self.on("directory_audits", True):
            graph("directory_audits", "Entra ID changes", "auditLogs/directoryAudits", "activityDateTime", "azure_audit",
                  "AuditLog.Read.All")
        if self.on("risk"):
            graph("risk", "Entra ID risk detections", "identityProtection/riskDetections", "detectedDateTime", "entra_risk",
                  "IdentityRiskEvent.Read.All", every=120)
        if self.on("defender"):
            graph("defender", "Microsoft Defender alerts", "security/alerts_v2", "lastUpdateDateTime", "ms_defender",
                  "SecurityAlert.Read.All", every=120, overlap=600)
        for sub in self.many("subscription_ids", GUID, "Subscription IDs"):
            feeds.append(Feed(f"activity:{sub.lower()}", f"Activity log {sub[:8]}…", self.by_window, "the role Monitoring Reader "
                              "on the subscription", page=lambda a, b, t, s=sub: self._activity(s, a, b, t)))
        if self.on("m365"):
            if not self.cloud["o365"]:
                raise NotALog("the Microsoft 365 activity feed is not available in this Microsoft cloud")
            types = ["Audit.Exchange", "Audit.SharePoint", "Audit.General", "DLP.All"]
            if not self.on("signins", True) and not self.on("directory_audits", True):
                types.append("Audit.AzureActiveDirectory")                 # the same sign-ins that Graph delivers
            for t in types:
                feeds.append(Feed(f"m365:{t}", f"Microsoft 365 {t}", self.by_window, "ActivityFeed.Read" + (
                    "Dlp" if t == "DLP.All" else ""), every=120, lag=30, overlap=3600, window=86000, pages=5,
                    page=lambda a, b, tok, ct=t: self._m365(ct, a, b, tok)))
        tables = self.many("log_tables", "|".join(LOG_TABLES), "Log Analytics tables")
        if tables:
            self.workspace = self.text("workspace_id", GUID, "Log Analytics workspace ID")
            for t in tables:
                feeds.append(Feed(f"loganalytics:{t}", f"Log Analytics {t}", self.by_window, "the role Log Analytics Reader on "
                                  "the workspace", lag=30, overlap=0, page=lambda a, b, tok, tb=t: self._table(tb, a, b, tok)))
        self._started: set[str] = set()
        self._blobs: dict[str, list[dict[str, Any]]] = {}
        return feeds

    def _token(self, scope: str) -> tuple[str, float]:
        a = self.client.request("POST", f"https://{self.cloud['login']}/{self.tenant_id}/oauth2/v2.0/token",
                                headers={"content-type": "application/x-www-form-urlencoded"},
                                body=urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                                "client_secret": self.client_secret, "scope": scope}).encode())
        doc = a.object()
        return str(doc.get("access_token") or ""), float(doc.get("expires_in") or 300)

    def _get(self, url: str, scope: str, method: str = "GET", body: bytes = b"") -> Answer:
        h = {"authorization": f"Bearer {self.tokens.get(scope)}", "accept": "application/json",
             **({"content-type": "application/json"} if body else {})}
        try:
            return self.client.request(method, url, headers=h, body=body)
        except CloudError as exc:
            if exc.status == 401:                                          # revoked or replaced: sign in again next time
                self.tokens.forget()
            raise

    def _graph(self, path: str, when: str, st: str, start: float, end: float,
               token: str | None) -> tuple[list[Record], str | None]:
        base = f"https://{self.cloud['graph']}/v1.0/{path}"
        url = token or f"{base}?{urlencode({'$filter': f'{when} ge {iso(start)} and {when} lt {iso(end)}', '$top': '500'})}"
        if not url.startswith(base + "?"):
            raise NotALog("the next page points somewhere else")
        doc = self._get(url, f"https://{self.cloud['graph']}/.default").object()
        return [(st, x, f"{x.get('id')}|{x.get('lastUpdateDateTime')}" if st == "ms_defender" else str(x.get("id") or "") or None)
                for x in items(doc, "value")], token_text(doc.get("@odata.nextLink"))

    def _activity(self, sub: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        base = f"https://{self.cloud['arm']}/subscriptions/{sub}/providers/"
        flt = f"eventTimestamp ge '{iso(start)}' and eventTimestamp le '{iso(end)}'"
        url = token or (f"{base}Microsoft.Insights/eventtypes/management/values?"
                        + urlencode({"api-version": "2015-04-01", "$filter": flt}, quote_via=quote))
        if not url.lower().startswith(base.lower()):
            raise NotALog("the next page points somewhere else")
        doc = self._get(url, self.cloud["arm_scope"]).object()
        return [("azure_activity", x, str(x.get("eventDataId") or x.get("id") or "") or None) for x in items(doc, "value")], \
            token_text(doc.get("nextLink"))

    def _m365(self, content: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        host, scope = self.cloud["o365"], f"https://{self.cloud['o365']}/.default"
        root = f"https://{host}/api/v1.0/{self.tenant_id}/activity/feed"
        who = urlencode({"PublisherIdentifier": self.tenant_id})
        if content not in self._started:
            try:
                self._get(f"{root}/subscriptions/start?contentType={content}&{who}", scope, "POST")
            except CloudError as exc:
                if exc.code != "AF20024":                                  # already started
                    raise
            self._started.add(content)
        start = max(start, self.clock() - 7 * 86400 + 600)
        url = token or (f"{root}/subscriptions/content?" + urlencode({"contentType": content, "startTime": iso(start)[:-1],
                                                                      "endTime": iso(max(end, start + 60))[:-1]}) + f"&{who}")
        if urlsplit(url).hostname != host:
            raise NotALog("the next page points somewhere else")
        a = self._get(url, scope)
        blobs = a.json()
        if not isinstance(blobs, list):
            raise NotALog("the answer is not the expected list of logs")
        out: list[Record] = []
        for b in blobs[:500]:
            uri = str(as_dict(b).get("contentUri") or "")
            if urlsplit(uri).hostname != host:
                self.refuse("audit content at another address")
                continue
            if uri not in self._blobs:                                     # kept until the page is complete, so being asked
                try:                                                       # to slow down does not start it all over again
                    doc = self._get(f"{uri}{'&' if '?' in uri else '?'}{who}", scope).json()
                except CloudError as exc:
                    if exc.code not in ("AF20051", "AF20050") and exc.status != 404:
                        raise
                    self.refuse("audit content that Microsoft no longer keeps")
                    doc = []
                self._blobs[uri] = [r for r in doc if isinstance(r, dict)] if isinstance(doc, list) else []
            out += [("m365", r, str(r.get("Id") or "") or None) for r in self._blobs[uri]]
        for b in blobs:
            self._blobs.pop(str(as_dict(b).get("contentUri") or ""), None)
        return out, token_text(a.headers.get("nextpageuri"))

    def _table(self, table: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        size, skip = 5000, int(token or 0)
        kql = (f"{table} | where ingestion_time() >= datetime({iso(start)}) and ingestion_time() < datetime({iso(end)}) "
               f"| sort by ingestion_time() asc, TimeGenerated asc | serialize ala_row = row_number() "
               f"| where ala_row > {skip} | take {size} | project-away ala_row")
        a = self._get(f"https://{self.cloud['logs']}/v1/workspaces/{self.workspace}/query", self.cloud["logs_scope"], "POST",
                      json.dumps({"query": kql}).encode())
        out: list[Record] = []
        n = 0
        for t in items(a.object(), "tables")[:1]:
            cols = [str(as_dict(c).get("name")) for c in t.get("columns") or []]
            for row in t.get("rows") or []:
                n += 1
                if isinstance(row, list) and len(row) == len(cols):
                    doc = {c: v for c, v in zip(cols, row) if v not in (None, "")}
                    out.append((*objects.table_row(table, LOG_TABLES[table], doc), None))
        return out, str(skip + n) if n >= size else None


# ------------------------------------------------------------------------- Google Cloud
GCP_LOGS = {
    "audit": ("Cloud Audit Logs", True, ["cloudaudit.googleapis.com/activity", "cloudaudit.googleapis.com/data_access",
                                         "cloudaudit.googleapis.com/system_event", "cloudaudit.googleapis.com/policy"]),
    "network": ("network logs", False, ["compute.googleapis.com/vpc_flows", "compute.googleapis.com/firewall",
                                        "networkmanagement.googleapis.com/vpc_flows", "ids.googleapis.com/threat"]),
    "dns": ("DNS queries", False, ["dns.googleapis.com/dns_queries"]),
    "web": ("load balancer requests", False, ["requests"]),
}


class GcpConnector(CloudConnector):
    vendor = kind = "gcp"

    def build(self) -> list[Feed]:
        self.google = GoogleKey.parse(self.secret("service_account_json", "Service account key"))
        self.tokens = TokenCache(self._token, lambda: self.clock())
        self.resources = self.many("resources", r"(?:projects/[a-z][a-z0-9.:-]{4,61}[a-z0-9]|(?:organizations|folders)/\d{1,20})",
                                   "Resources")
        feeds = []
        for name, (label, default, ids) in GCP_LOGS.items():
            if self.on(name, default):
                if not self.resources:
                    raise NotALog("name at least one resource, for example projects/my-project or organizations/123456789")
                feeds.append(Feed(name, f"Google Cloud {label}", self.by_window, "the role Logs Viewer (for data access logs: "
                                  "Private Logs Viewer)", every=60, gap=3, pages=3, lag=30, overlap=300,
                                  page=lambda a, b, t, i=ids: self._entries(i, a, b, t)))
        if self.on("scc"):
            self.org = self.text("organization_id", r"\d{1,20}", "Organization ID")
            feeds.append(Feed("scc", "Security Command Center", self.by_window, "the role Security Center Findings Viewer",
                              every=120, overlap=600, window=7 * 86400, page=self._scc))
        return feeds

    def _token(self, scope: str) -> tuple[str, float]:
        scope, _, subject = scope.partition("#")
        a = self.client.request(
            "POST", "https://oauth2.googleapis.com/token", headers={"content-type": "application/x-www-form-urlencoded"},
            body=urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                            "assertion": self.google.assertion(scope, subject=subject or None, now=self.clock())}).encode())
        doc = a.object()
        return str(doc.get("access_token") or ""), float(doc.get("expires_in") or 300)

    def _call(self, method: str, url: str, scope: str, body: bytes = b"") -> dict[str, Any]:
        h = {"authorization": f"Bearer {self.tokens.get(scope)}", **({"content-type": "application/json"} if body else {})}
        try:
            return self.client.request(method, url, headers=h, body=body).object()
        except CloudError as exc:
            if exc.status == 401:
                self.tokens.forget()
            raise

    def _entries(self, ids: list[str], start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        which = " OR ".join(f'log_id("{i}")' for i in ids)
        body = {"resourceNames": self.resources, "orderBy": "timestamp asc", "pageSize": 1000,
                "filter": f'timestamp >= "{iso(start)}" AND timestamp < "{iso(end)}" AND ({which})',
                **({"pageToken": token} if token else {})}
        doc = self._call("POST", "https://logging.googleapis.com/v2/entries:list",
                         "https://www.googleapis.com/auth/logging.read", json.dumps(body).encode())
        out: list[Record] = []
        for e in items(doc, "entries"):
            out.append((guess_type(e) or "gcp_log", e, f"{e.get('logName')}|{e.get('timestamp')}|{e.get('insertId')}"))
        return out, token_text(doc.get("nextPageToken"))

    def _scc(self, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        q = {"filter": f'event_time >= "{iso(start)}" AND event_time < "{iso(end)}" AND state = "ACTIVE"', "pageSize": "500",
             "orderBy": "event_time", **({"pageToken": token} if token else {})}
        doc = self._call("GET", f"https://securitycenter.googleapis.com/v2/organizations/{self.org}/sources/-/findings?"
                         + urlencode(q), "https://www.googleapis.com/auth/cloud-platform")
        out = []
        for r in items(doc, "listFindingsResults"):
            f = as_dict(r.get("finding"))
            out.append(("gcp_scc", r, f"{f.get('name')}|{f.get('eventTime')}"))
        return out, token_text(doc.get("nextPageToken"))


WORKSPACE_LOGS = ("login", "admin", "token", "user_accounts", "groups_enterprise", "drive", "gmail", "saml", "rules", "mobile",
                  "context_aware_access", "access_transparency", "chat", "meet", "calendar", "chrome", "vault")


class WorkspaceConnector(GcpConnector):
    kind = "google_workspace"

    def build(self) -> list[Feed]:
        self.google = GoogleKey.parse(self.secret("service_account_json", "Service account key"))
        self.tokens = TokenCache(self._token, lambda: self.clock())
        self.admin = self.text("admin_email", r"[^@\s#]{1,64}@[A-Za-z0-9.-]{1,190}", "Administrator e-mail")
        apps = self.many("applications", "|".join(WORKSPACE_LOGS), "Applications") or ["login", "admin", "token", "drive"]
        return [Feed(f"workspace:{a}", f"Google Workspace {a}", self.by_window, "domain-wide delegation for the scope "
                     "admin.reports.audit.readonly", every=120, lag=60, overlap=3600, window=86400,
                     page=lambda s, e, t, app=a: self._reports(app, s, e, t)) for a in apps]

    def _reports(self, app: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        q = {"startTime": iso(start), "endTime": iso(end), "maxResults": "1000", **({"pageToken": token} if token else {})}
        doc = self._call("GET", f"https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/{app}?"
                         + urlencode(q), f"https://www.googleapis.com/auth/admin.reports.audit.readonly#{self.admin}")
        return [("google_workspace", x, "|".join(str(as_dict(x.get("id")).get(k)) for k in ("time", "uniqueQualifier")))
                for x in items(doc, "items")], token_text(doc.get("nextPageToken"))


# --------------------------------------------------------------------------- Oracle Cloud
OCID = r"ocid1\.[a-z0-9]{2,40}\.[a-z0-9-]{1,20}\.[a-z0-9-]{0,40}\.[a-z0-9.]{8,100}"


class OciConnector(CloudConnector):
    vendor = kind = "oci"

    def build(self) -> list[Feed]:
        self.region = self.text("region", r"[a-z]{2,3}(?:-[a-z]+)+-\d{1,2}", "Region")
        tenancy, user = self.text("tenancy_ocid", OCID, "Tenancy OCID"), self.text("user_ocid", OCID, "User OCID")
        fp = self.text("fingerprint", r"[0-9a-f]{2}(?::[0-9a-f]{2}){15}", "Key fingerprint")
        self.key, self.key_id = load_rsa_key(self.secret("private_key", "Private key")), f"{tenancy}/{user}/{fp}"
        feeds = []
        if self.on("audit", True):
            for c in self.many("compartment_ocids", OCID, "Compartment OCIDs") or [tenancy]:
                feeds.append(Feed(f"audit:{c}", f"Oracle Cloud audit …{c[-6:]}", self.by_window,
                                  'the policy "read audit-events in tenancy"', page=lambda a, b, t, c=c: self._audit(c, a, b, t)))
        for g in self.many("log_scopes", rf"{OCID}(?:/{OCID}){{0,2}}", "Log groups"):
            feeds.append(Feed(f"logs:{g}", f"Oracle Cloud logs …{g[-6:]}", self.by_window,
                              'the policy "read log-content in tenancy"', overlap=300, page=lambda a, b, t, g=g: self._logs(g, a, b, t)))
        return feeds

    def _call(self, method: str, url: str, body: bytes = b"") -> Answer:
        return self.client.request(method, url, body=body, headers={"accept": "application/json"},
                                   sign=lambda m, u, h, b: sign_oci(m, u, h, b, key=self.key, key_id=self.key_id))

    def _audit(self, compartment: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        q = {"compartmentId": compartment, "startTime": iso(start // 60 * 60), "endTime": iso((end // 60 + 1) * 60),
             **({"page": token} if token else {})}                         # the service accepts whole minutes only
        a = self._call("GET", f"https://audit.{self.region}.oraclecloud.com/20190901/auditEvents?{urlencode(q)}")
        docs = a.json()
        if not isinstance(docs, list):
            raise NotALog("the answer is not the expected list of logs")
        return [("oci_audit", x, str(x.get("eventId") or "") or None) for x in docs if isinstance(x, dict)], \
            token_text(a.headers.get("opc-next-page"))

    def _logs(self, scope: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        q = {"limit": "1000", **({"page": token} if token else {})}
        a = self._call("POST", f"https://logging.{self.region}.oci.oraclecloud.com/20190909/search?{urlencode(q)}",
                       json.dumps({"timeStart": iso(start), "timeEnd": iso(end), "isReturnFieldInfo": False,
                                   "searchQuery": f'search "{scope}" | sort by datetime asc'}).encode())
        out: list[Record] = []
        for r in items(a.object(), "results"):
            data = as_dict(r.get("data"))
            content = as_dict(data.get("logContent")) or data
            out.append((guess_type(content) or "oci", content, str(content.get("id") or "") or None))
        return out, token_text(a.headers.get("opc-next-page"))


# -------------------------------------------------------------------------- Alibaba Cloud
class AlibabaConnector(CloudConnector):
    vendor = kind = "alibaba"

    def build(self) -> list[Feed]:
        self.access, self.secret_key = self.secret("access_key_id", "AccessKey ID"), self.secret("access_key_secret",
                                                                                                  "AccessKey secret")
        regions = self.many("regions", r"[a-z]{2}-[a-z]+(?:-[a-z0-9]+)*", "Regions", 40)
        if not regions:
            raise NotALog("name at least one region, for example cn-hangzhou or eu-central-1")
        feeds = []
        if self.on("actiontrail", True):
            feeds += [Feed(f"actiontrail:{r}", f"ActionTrail ({r})", self.by_window, "actiontrail:LookupEvents", gap=1, pages=3,
                           page=lambda a, b, t, r=r: self._trail(r, a, b, t)) for r in regions]
        if self.on("security_center"):
            host = "tds.cn-shanghai.aliyuncs.com" if regions[0].startswith("cn-") else "tds.ap-southeast-1.aliyuncs.com"
            feeds.append(Feed("security_center", "Security Center alerts", self.by_window, "yundun-sas:DescribeSuspEvents",
                              every=120, overlap=600, window=7 * 86400, page=lambda a, b, t: self._alerts(host, a, b, t)))
        return feeds

    def _call(self, host: str, action: str, version: str, q: dict[str, str]) -> dict[str, Any]:
        url = f"https://{host}/?" + "&".join(f"{k}={quote(v, safe='-_.~')}" for k, v in sorted(q.items()))
        return self.client.request("POST", url, operation=action, sign=lambda m, u, h, b: sign_alibaba(
            m, u, {**h, "accept": "application/json"}, b, self.access, self.secret_key, action=action, version=version,
            nonce=uuid.uuid4().hex)).object()

    def _trail(self, region: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        doc = self._call(f"actiontrail.{region}.aliyuncs.com", "LookupEvents", "2020-07-06",
                         {"StartTime": iso(start), "EndTime": iso(end), "MaxResults": "50", "Direction": "FORWARD",
                          **({"NextToken": token} if token else {})})
        return [("alibaba", x, str(x.get("eventId") or "") or None) for x in items(doc, "Events")], \
            token_text(doc.get("NextToken"))

    def _alerts(self, host: str, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        page = int(token or 1)
        doc = self._call(host, "DescribeSuspEvents", "2018-12-03", {"CurrentPage": str(page), "PageSize": "100", "Lang": "en",
                                                                    "SortColumn": "lastTime", "SortType": "desc"})
        rows = items(doc, "SuspEvents")
        stamps = [float(r.get("LastTimeStamp") or 0) / 1000 for r in rows]
        out: list[Record] = [("alibaba_sas", r, f"{r.get('Id')}|{r.get('LastTimeStamp')}") for r, t in zip(rows, stamps)
                             if start <= t < end]
        more = len(rows) >= 100 and stamps and min(stamps) >= start and page < 100      # the list is newest first
        return out, str(page + 1) if more else None


# ------------------------------------------------------------------------------ IBM Cloud
class IbmConnector(CloudConnector):
    vendor = kind = "ibm"
    PAGE = 10_000

    def build(self) -> list[Feed]:
        self.api_key = self.secret("api_key", "API key")
        self.region = self.text("region", r"[a-z]{2}(?:-[a-z]+)+", "Region")
        self.instance = self.text("instance_id", GUID, "IBM Cloud Logs instance ID")
        self.tokens = TokenCache(self._token, lambda: self.clock())
        self.tier = "archive" if self.on("archive") else "frequent_search"
        return [Feed("logs", "IBM Cloud Logs", self._pull, "the role Reader (logs.logs-data-api-high.read) on the instance",
                     overlap=300, window=900)]

    def _token(self, scope: str) -> tuple[str, float]:
        doc = self.client.request(
            "POST", "https://iam.cloud.ibm.com/identity/token", headers={"content-type": "application/x-www-form-urlencoded",
                                                                        "accept": "application/json"},
            body=urlencode({"grant_type": "urn:ibm:params:oauth:grant-type:apikey", "apikey": self.api_key}).encode()).object()
        return str(doc.get("access_token") or ""), float(doc.get("expires_in") or 300)

    def _pull(self, f: Feed, st: dict[str, Any], limit: int) -> tuple[list[Record], dict[str, Any], bool]:
        """The query has no pages: a window that is too full is read again in smaller pieces."""
        span = float(st.get("span") or f.window)
        sub = Feed(f.name, f.label, f.pull, lag=f.lag, overlap=min(f.overlap, span / 2), window=span, pages=1)
        full = False

        def page(start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
            nonlocal full
            rows = self._query(start, end)
            full = len(rows) >= self.PAGE
            return rows, None
        sub.page = page
        out, new, more = self.by_window(sub, {k: v for k, v in st.items() if k != "span"}, limit)
        if full and span > 5:
            return [], {**{k: v for k, v in st.items() if k != "span"}, "span": max(5.0, span / 4)}, True
        return out, {**new, "span": min(f.window, span * 2) if not full else span}, more

    def _query(self, start: float, end: float) -> list[Record]:
        body = {"query": f"source logs | limit {self.PAGE}",
                "metadata": {"start_date": iso(start), "end_date": iso(end), "tier": self.tier, "syntax": "dataprime",
                             "limit": self.PAGE}}
        a = self.client.request(
            "POST", f"https://{self.instance}.api.{self.region}.logs.cloud.ibm.com/v1/query", body=json.dumps(body).encode(),
            headers={"authorization": f"Bearer {self.tokens.get('')}", "accept": "text/event-stream",
                     "content-type": "application/json"})
        return list(self._rows(a.body))

    def _rows(self, body: bytes) -> Iterator[Record]:
        for line in body.decode("utf-8", "replace").splitlines():
            if not line.startswith("data:"):
                continue
            try:
                doc = as_dict(safe_loads(line[5:].strip() or "{}"))
            except ValueError:
                self.refuse("not JSON")
                continue
            if doc.get("error"):
                raise NotALog("IBM Cloud Logs could not run the query")
            for r in as_dict(doc.get("result")).get("results") or []:
                meta = {str(as_dict(m).get("key")): as_dict(m).get("value") for m in as_dict(r).get("metadata") or []}
                try:
                    data = safe_loads(str(as_dict(r).get("user_data") or "{}"))
                except ValueError:
                    data = {"message": as_dict(r).get("user_data")}
                yield (*objects.ibm_row(data), str(meta.get("logid") or "") or None)


# ------------------------------------------------------------------------- Okta and GitHub
class OktaConnector(CloudConnector):
    vendor = kind = "okta"

    def build(self) -> list[Feed]:
        self.base = str(self.p.get("url") or "").rstrip("/").lower()
        self.api_token = self.secret("token", "API token")
        try:
            self.client.find("GET", f"{self.base}/api/v1/logs")
        except NotALog as exc:
            raise NotALog("give the Okta address of your organisation, for example https://example.okta.com") from exc
        return [Feed("system_log", "Okta system log", self._pull, "a token of a Read-only Administrator", every=30, gap=1)]

    def _pull(self, f: Feed, st: dict[str, Any], limit: int) -> tuple[list[Record], dict[str, Any], bool]:
        url = st.get("next") or f"{self.base}/api/v1/logs?" + urlencode(
            {"since": st.get("since") or iso(float(st.get("from") or self.clock() - self.lookback)), "limit": "1000", "sortOrder": "ASCENDING"})
        if not url.startswith(f"{self.base}/api/v1/logs?"):
            raise NotALog("the next page points somewhere else")
        out: list[Record] = []
        for _ in range(f.pages):
            try:
                a = self.client.request("GET", url, headers={"authorization": f"SSWS {self.api_token}", "accept": "application/json"})
            except CloudError as exc:
                if out:
                    return out, st, True
                if st.get("next") and exc.status in (400, 404, 410) and st.get("last"):    # the saved link is too old: by time
                    since = parse_time(st["last"]).timestamp() - 300
                    return out, {"since": iso(since), "last": st["last"], "seen": st.get("seen") or []}, True
                raise
            docs = a.json()
            if not isinstance(docs, list):
                raise NotALog("the answer is not the expected list of logs")
            rows = [d for d in docs if isinstance(d, dict)]
            known = set(st.get("seen") or [])
            fresh = [d for d in rows if _short(str(d.get("uuid"))) not in known]
            out += [("okta", d, str(d.get("uuid") or "") or None) for d in fresh]
            st = {**st, "seen": [*(st.get("seen") or []), *(_short(str(d.get("uuid"))) for d in fresh)][-2000:]}
            following = link_next(a.headers)
            if rows and isinstance(rows[-1].get("published"), str):
                st = {**st, "last": rows[-1]["published"][:40]}
            if following:
                if not following.startswith(f"{self.base}/api/v1/logs?"):
                    raise NotALog("the next page points somewhere else")
                url = following
                st = {**st, "next": following}
            if not rows or not following or len(out) >= limit:
                return out, st, bool(rows and following)
        return out, st, True


class GithubConnector(CloudConnector):
    vendor = kind = "github"

    def build(self) -> list[Feed]:
        self.host = self.text("host", r"api\.github\.com|api\.[a-z0-9][a-z0-9-]{0,62}\.ghe\.com", "API host", default="api.github.com")
        scope = "enterprises" if str(self.p.get("scope") or "organization") == "enterprise" else "orgs"
        self.name = self.text("organization", r"[A-Za-z0-9][A-Za-z0-9-]{0,99}", "Organisation")
        self.url = f"https://{self.host}/{scope}/{self.name}/audit-log"
        self.pat = self.secret("token", "Access token")
        return [Feed("audit_log", "GitHub audit log", self.by_window, "a token with read:audit_log", overlap=600, window=86400,
                     every=60, page=self._page)]

    def _page(self, start: float, end: float, token: str | None) -> tuple[list[Record], str | None]:
        q = [("phrase", f"created:{iso(start)}..{iso(end)}"), ("include", "all"), ("order", "asc"), ("per_page", "100"),
             *([("after", token)] if token else [])]
        a = self.client.request("GET", f"{self.url}?{urlencode(q)}", headers={
            "authorization": f"Bearer {self.pat}", "accept": "application/vnd.github+json", "x-github-api-version": "2022-11-28"})
        docs = a.json()
        if not isinstance(docs, list):
            raise NotALog("the answer is not the expected list of logs")
        following = link_next(a.headers)
        cursor = dict(parse_qsl(urlsplit(following).query)).get("after") if following else None      # only the cursor is used
        return [("github", d, str(d.get("_document_id") or "") or None) for d in docs if isinstance(d, dict)], token_text(cursor)


CLOUD_CONNECTORS: dict[str, type[CloudConnector]] = {c.kind: c for c in (
    AwsConnector, AzureConnector, GcpConnector, WorkspaceConnector, OciConnector, AlibabaConnector, IbmConnector,
    OktaConnector, GithubConnector)}
