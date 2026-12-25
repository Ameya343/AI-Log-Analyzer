"""Stand-ins for the cloud vendors' log services: signatures and tokens are checked, pages are served in the vendor's own
form, events become visible late, page links expire and requests are throttled. Nothing here reaches the network."""
from __future__ import annotations

import base64
import gzip
import json
import random
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qs, parse_qsl, quote, unquote, urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ala.cloud.auth import AwsKeys, sign_alibaba, sign_aws

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc).timestamp()
RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = RSA.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
GOOGLE_JSON = json.dumps({"type": "service_account", "client_email": "ala@demo-project.iam.gserviceaccount.com",
                          "private_key": PEM, "private_key_id": "k1", "token_uri": "https://evil.example/token"})
TENANT = "11111111-2222-4333-8444-555555555555"
SUB = "99999999-2222-4333-8444-555555555555"
TENANCY = "ocid1.tenancy.oc1..aaaaaaaademotenancy"
FP = ":".join(["ab"] * 16)


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + "Z"


def when(text: str) -> float:
    return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=timezone.utc).timestamp() if text else 0.0


@dataclass
class Item:
    id: str
    at: float                        # when it happened
    seen_from: float                 # when the vendor shows it


# ------------------------------------------------------------------ one record in every vendor's form
def cloudtrail(i: Item) -> dict:
    return {"eventVersion": "1.10", "eventID": i.id, "eventTime": iso(i.at), "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances", "awsRegion": "eu-west-1", "sourceIPAddress": "198.51.100.7", "userAgent": "aws-cli",
            "recipientAccountId": "123456789012", "readOnly": True, "eventType": "AwsApiCall",
            "userIdentity": {"type": "IAMUser", "userName": "dana", "arn": "arn:aws:iam::123456789012:user/dana"}}


def guardduty(i: Item) -> dict:
    return {"schemaVersion": "2.0", "accountId": "123456789012", "region": "eu-west-1", "id": i.id, "severity": 8,
            "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller", "title": "Calls from a known bad address",
            "updatedAt": iso(i.at), "createdAt": iso(i.at), "service": {"action": {"awsApiCallAction": {
                "remoteIpDetails": {"ipAddressV4": "203.0.113.9"}}}}, "resource": {"accessKeyDetails": {"userName": "dana"}}}


def securityhub(i: Item) -> dict:
    return {"SchemaVersion": "2018-10-08", "Id": f"arn:aws:securityhub:eu-west-1:123456789012:finding/{i.id}",
            "ProductArn": "arn:aws:securityhub:eu-west-1::product/aws/inspector", "ProductName": "Inspector",
            "AwsAccountId": "123456789012", "GeneratorId": "g", "Types": ["TTPs/Initial Access"], "Title": "Finding",
            "Description": "d", "UpdatedAt": iso(i.at), "CreatedAt": iso(i.at), "Severity": {"Label": "HIGH"},
            "RecordState": "ACTIVE", "Resources": [{"Type": "AwsEc2Instance", "Id": "i-1"}]}


def signin(i: Item) -> dict:
    return {"id": i.id, "createdDateTime": iso(i.at), "userPrincipalName": "dana@example.com", "userId": "u1",
            "appDisplayName": "Office", "ipAddress": "198.51.100.7", "status": {"errorCode": 0}, "clientAppUsed": "Browser",
            "location": {"countryOrRegion": "DE"}}


def directory_audit(i: Item) -> dict:
    return {"id": i.id, "activityDateTime": iso(i.at), "activityDisplayName": "Update user", "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": "dana@example.com", "ipAddress": "198.51.100.7"}},
            "targetResources": [{"userPrincipalName": "lee@example.com"}]}


def risk(i: Item) -> dict:
    return {"id": i.id, "riskEventType": "unfamiliarFeatures", "riskLevel": "medium", "detectedDateTime": iso(i.at),
            "activityDateTime": iso(i.at), "userPrincipalName": "dana@example.com", "ipAddress": "198.51.100.7"}


def defender(i: Item) -> dict:
    return {"id": i.id, "title": "Suspicious process", "severity": "high", "serviceSource": "microsoftDefenderForEndpoint",
            "createdDateTime": iso(i.at), "lastUpdateDateTime": iso(i.at), "mitreTechniques": ["T1059.001"], "evidence": []}


def activity(i: Item) -> dict:
    return {"eventDataId": i.id, "eventTimestamp": iso(i.at), "caller": "dana@example.com", "correlationId": "c1",
            "operationName": {"value": "Microsoft.Compute/virtualMachines/write"}, "status": {"value": "Succeeded"},
            "httpRequest": {"clientIpAddress": "198.51.100.7"}, "resourceId": f"/subscriptions/{SUB}/x"}


def m365(i: Item) -> dict:
    return {"Id": i.id, "CreationTime": iso(i.at)[:-1], "Operation": "FileAccessed", "Workload": "SharePoint", "RecordType": 6,
            "UserId": "dana@example.com", "ClientIP": "198.51.100.7", "ResultStatus": "Succeeded", "ObjectId": "https://x/y.docx"}


def gcp_audit(i: Item) -> dict:
    return {"insertId": i.id, "timestamp": iso(i.at), "logName": "projects/demo-project/logs/cloudaudit.googleapis.com%2Factivity",
            "resource": {"type": "gce_instance", "labels": {"project_id": "demo-project"}}, "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": "compute.googleapis.com",
                "methodName": "v1.compute.instances.insert", "authenticationInfo": {"principalEmail": "dana@example.com"},
                "requestMetadata": {"callerIp": "198.51.100.7"}}}


def scc(i: Item) -> dict:
    return {"finding": {"name": f"organizations/1/sources/2/findings/{i.id}", "category": "Persistence: IAM Anomalous Grant",
                        "eventTime": iso(i.at), "severity": "HIGH", "state": "ACTIVE", "findingClass": "THREAT",
                        "resourceName": "//cloudresourcemanager.googleapis.com/projects/1"}, "resource": {"name": "r"}}


def workspace(i: Item) -> dict:
    return {"kind": "admin#reports#activity", "id": {"time": iso(i.at), "uniqueQualifier": i.id, "applicationName": "login"},
            "actor": {"email": "dana@example.com"}, "ipAddress": "198.51.100.7", "events": [{"type": "login", "name": "login_success"}]}


def oci(i: Item) -> dict:
    return {"eventId": i.id, "eventTime": iso(i.at), "eventType": "com.oraclecloud.computeapi.launchinstance.end",
            "source": "ComputeApi", "data": {"eventName": "LaunchInstance", "compartmentId": TENANCY, "identity": {
                "principalName": "dana", "ipAddress": "198.51.100.7"}, "response": {"status": "200"}}}


def oci_flow(i: Item) -> dict:
    return {"data": {"datetime": int(i.at * 1000), "logContent": {
        "id": i.id, "time": iso(i.at), "type": "com.oraclecloud.vcn.flowlogs.DataEvent", "data": {
            "sourceAddress": "10.0.0.5", "destinationAddress": "203.0.113.9", "sourcePort": 40000, "destinationPort": 443,
            "protocol": 6, "packets": 3, "bytesOut": 900, "action": "ACCEPT", "status": "OK", "startTime": int(i.at),
            "endTime": int(i.at) + 10}}}}


def alibaba(i: Item) -> dict:
    return {"eventId": i.id, "eventTime": iso(i.at), "eventName": "RunInstances", "serviceName": "Ecs", "eventRW": "Write",
            "eventSource": "ecs.aliyuncs.com", "acsRegion": "eu-central-1", "sourceIpAddress": "198.51.100.7",
            "userIdentity": {"type": "ram-user", "userName": "dana", "accountId": "5"}}


def alibaba_alert(i: Item) -> dict:
    return {"Id": i.id, "AlarmEventName": "webshell", "AlarmEventNameDisplay": "Webshell found", "Level": "serious",
            "LastTimeStamp": int(i.at * 1000), "InstanceName": "web-1", "IntranetIp": "10.0.0.5"}


def ibm(i: Item) -> dict:
    return {"id": i.id, "eventTime": iso(i.at), "action": "iam-identity.serviceid-apikey.create", "outcome": "success",
            "initiator": {"id": "IBMid-1", "name": "dana@example.com", "host": {"address": "198.51.100.7"}},
            "target": {"id": "crn:v1:t", "name": "key"}, "observer": {"name": "ActivityTracker"}}


def okta(i: Item) -> dict:
    return {"uuid": i.id, "published": iso(i.at), "eventType": "user.session.start", "outcome": {"result": "SUCCESS"},
            "actor": {"alternateId": "dana@example.com", "id": "00u1", "type": "User"}, "client": {"ipAddress": "198.51.100.7"}}


def github(i: Item) -> dict:
    return {"_document_id": i.id, "@timestamp": int(i.at * 1000), "action": "repo.create", "actor": "dana", "org": "example",
            "actor_ip": "198.51.100.7"}


def reply(doc: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=doc, headers={k.replace("_", "-"): v for k, v in headers.items()})


@dataclass
class FakeCloud:
    """All vendors behind one transport. ``feeds`` holds the events of every log, ``objects`` the files of buckets."""

    rng: random.Random = field(default_factory=lambda: random.Random(1))
    now: float = NOW
    page: int = 7
    feeds: dict[str, list[Item]] = field(default_factory=dict)
    objects: dict[str, tuple[bytes, float]] = field(default_factory=dict)
    throttle: float = 0.0            # chance of "slow down"
    stale: float = 0.0               # chance that a page link has expired
    denied: set[str] = field(default_factory=set)
    requests: list[tuple[str, str]] = field(default_factory=list)
    started: set[str] = field(default_factory=set)
    keys: AwsKeys = field(default_factory=lambda: AwsKeys("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG"))

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def visible(self, name: str, start: float, end: float, *, newest_first: bool = False) -> list[Item]:
        rows = [i for i in self.feeds.get(name, []) if start <= i.at < end and i.seen_from <= self.now]
        return sorted(rows, key=lambda i: (i.at, i.id), reverse=newest_first)

    def cut(self, rows: list[Item], token: str | None, size: int | None = None) -> tuple[list[Item], str | None]:
        """A page by position, the way a vendor with a stable list pages."""
        size = size or self.page
        at = int(token.split("-")[1]) if token else 0
        return rows[at:at + size], f"tok-{at + size}" if at + size < len(rows) else None

    # -------------------------------------------------------------------------- routing
    def handle(self, r: httpx.Request) -> httpx.Response:
        url = str(r.url)
        host = r.url.host
        self.requests.append((r.method, url))
        if self.throttle and self.rng.random() < self.throttle and "token" not in url:
            return self.rng.choice([reply({"__type": "ThrottlingException"}, 400), reply({}, 429, retry_after="2"),
                                    reply({"error": {"code": "TooManyRequests"}}, 503)])
        if "amazonaws" in host:
            return self.aws(r)
        if host == "oauth2.googleapis.com":
            return self.google_token(r)
        if host.startswith("login."):
            form = dict(parse_qsl(r.content.decode()))
            if form.get("client_secret") != "s3cret":
                return reply({"error": "invalid_client", "error_description": "SECRET DETAIL"}, 401)
            return reply({"access_token": "ms|" + form["scope"], "expires_in": 3599})
        if host == "iam.cloud.ibm.com":
            return reply({"access_token": "ibm-token", "expires_in": 3600})
        for part, fn in (("graph.microsoft", self.graph), ("management.azure", self.arm), ("manage.office", self.o365),
                         ("loganalytics", self.log_analytics), ("logging.googleapis", self.gcp_logging),
                         ("securitycenter", self.gcp_scc), ("admin.googleapis", self.gworkspace), ("oraclecloud", self.oci),
                         ("aliyuncs", self.alibaba), ("logs.cloud.ibm", self.ibm), ("okta", self.okta), ("api.github", self.github)):
            if part in host:
                return fn(r)
        return httpx.Response(599)

    def deny(self, name: str) -> httpx.Response | None:
        return reply({"__type": "AccessDeniedException", "message": "arn:aws:SECRET DETAIL"}, 403) if name in self.denied else None

    def expired(self, token: str | None, code: str) -> httpx.Response | None:
        if token and self.stale and self.rng.random() < self.stale:
            return reply({"__type": code, "error": {"code": code}, "code": code}, 400)
        return None

    # ------------------------------------------------------------------------------ AWS
    def aws(self, r: httpx.Request) -> httpx.Response:
        service, region = r.url.host.split(".")[:2]
        keys = self.keys
        if r.headers.get("x-amz-security-token"):
            keys = AwsKeys("ASIATEMPORARY0000000", "temporary-secret", "session")
        sent = {k: v for k, v in r.headers.items() if k in re.search(r"SignedHeaders=([^,]+)", r.headers["authorization"])[1]
                .split(";") and k not in ("host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token")}
        stamp = datetime.strptime(r.headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
        want = sign_aws(r.method, str(r.url), sent, r.content, keys, region=region, service=service, now=stamp)
        if want["authorization"] != r.headers["authorization"]:
            return reply({"__type": "SignatureDoesNotMatch"}, 403)
        if service == "sts":
            form = dict(parse_qsl(r.content.decode()))
            assert form["RoleArn"].endswith("role/ala-log-reader") and form["ExternalId"] == "ext-1"
            c = {"AccessKeyId": "ASIATEMPORARY0000000", "SecretAccessKey": "temporary-secret", "SessionToken": "session"}
            if self.rng.random() < 0.5:
                return httpx.Response(200, headers={"content-type": "text/xml"}, text="<AssumeRoleResponse><Credentials>" + "".join(
                    f"<{k}>{v}</{k}>" for k, v in c.items()) + "</Credentials></AssumeRoleResponse>")
            return reply({"AssumeRoleResponse": {"AssumeRoleResult": {"Credentials": c}}})
        if service == "s3":
            return self.s3(r)
        body = json.loads(r.content or b"{}")
        target = r.headers.get("x-amz-target", "").rsplit(".", 1)[-1]
        if service == "cloudtrail":
            tok = body.get("NextToken")
            if err := self.deny("cloudtrail") or self.expired(tok, "InvalidNextTokenException"):
                return err
            assert target == "LookupEvents"
            rows = self.visible(f"cloudtrail:{region}", body["StartTime"], body["EndTime"], newest_first=True)
            page, nxt = self.cut(rows, tok)
            return reply({"Events": [{"EventId": i.id, "EventName": "x", "CloudTrailEvent": json.dumps(cloudtrail(i))}
                                     for i in page], **({"NextToken": nxt} if nxt else {})})
        if service == "logs":
            tok = body.get("nextToken")
            if err := self.deny("logs") or self.expired(tok, "InvalidParameterException"):
                return err
            rows = self.visible(f"logs:{body['logGroupName']}", body["startTime"] / 1000, body["endTime"] / 1000)
            page, nxt = self.cut(rows, tok)
            return reply({"events": [{"eventId": i.id, "timestamp": int(i.at * 1000), "message":
                                      f"2 123456789012 eni-1 10.0.0.5 203.0.113.9 4{i.id[-3:]} 443 6 5 400 {int(i.at)} {int(i.at) + 9} ACCEPT OK"}
                                     for i in page], **({"nextToken": nxt} if nxt else {})})
        if service == "guardduty":
            if err := self.deny("guardduty"):
                return err
            if r.method == "GET":
                return reply({"detectorIds": ["ab" * 16]})
            if r.url.path.endswith("/get"):
                by_id = {i.id: i for i in self.feeds.get("guardduty", [])}
                return reply({"findings": [guardduty(by_id[x]) for x in body["findingIds"]]})
            c = body["findingCriteria"]["criterion"]["updatedAt"]
            page, nxt = self.cut(self.visible("guardduty", c["greaterThanOrEqual"] / 1000, c["lessThan"] / 1000), body.get("nextToken"))
            return reply({"findingIds": [i.id for i in page], "nextToken": nxt or ""})
        if service == "securityhub":
            f = body["Filters"]["UpdatedAt"][0]
            page, nxt = self.cut(self.visible("securityhub", when(f["Start"]), when(f["End"])), body.get("NextToken"))
            return reply({"Findings": [securityhub(i) for i in page], **({"NextToken": nxt} if nxt else {})})
        return httpx.Response(599)

    def s3(self, r: httpx.Request) -> httpx.Response:
        _, bucket, *rest = r.url.raw_path.decode().split("?")[0].split("/", 2)
        if bucket != "logs-bucket":
            return httpx.Response(404, headers={"content-type": "application/xml"}, text="<Error><Code>NoSuchBucket</Code></Error>")
        if rest and rest[0]:
            data, _ = self.objects[unquote(rest[0])]
            return httpx.Response(200, content=data, headers={"content-type": "binary/octet-stream"})
        q = {k: v[0] for k, v in parse_qs(urlsplit(str(r.url)).query, keep_blank_values=True).items()}
        prefix, delim = q.get("prefix", ""), q.get("delimiter")
        after = q.get("continuation-token") or q.get("start-after") or ""
        keys, folders = [], set()
        for k, (data, mod) in sorted(self.objects.items()):
            if not k.startswith(prefix) or mod > self.now:
                continue
            if delim and delim in k[len(prefix):]:
                folders.add(prefix + k[len(prefix):].split(delim, 1)[0] + delim)
            elif k > after:
                keys.append((k, len(data), mod))
        page, more = keys[:self.page], len(keys) > self.page
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;")  # noqa: E731
        xml = ('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
               f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>"
               + (f"<NextContinuationToken>{esc(page[-1][0])}</NextContinuationToken>" if more else "")
               + "".join(f"<Contents><Key>{esc(k)}</Key><Size>{n}</Size><LastModified>{iso(m)[:-1]}.000Z</LastModified></Contents>"
                         for k, n, m in page)
               + "".join(f"<CommonPrefixes><Prefix>{esc(f)}</Prefix></CommonPrefixes>" for f in sorted(folders)) + "</ListBucketResult>")
        return httpx.Response(200, text=xml, headers={"content-type": "application/xml"})

    # ------------------------------------------------------------------------ Microsoft
    @staticmethod
    def bearer(r: httpx.Request, want: str) -> bool:
        return r.headers.get("authorization") == f"Bearer {want}"

    def graph(self, r: httpx.Request) -> httpx.Response:
        if not self.bearer(r, "ms|https://graph.microsoft.com/.default"):
            return reply({"error": {"code": "InvalidAuthenticationToken"}}, 401)
        name = r.url.path.rsplit("/", 1)[-1]
        if err := self.deny(name):
            return err
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        flt = q["$filter"]
        a, b = re.findall(r"\d{4}-\d\d-\d\dT[\d:]+Z", flt)
        tok = q.get("$skiptoken")
        if err := self.expired(tok, "Directory_ExpiredPageToken"):
            return err
        page, nxt = self.cut(self.visible(name, when(a), when(b), newest_first=True), tok)
        make = {"signIns": signin, "directoryAudits": directory_audit, "riskDetections": risk, "alerts_v2": defender}[name]
        link = f"https://{r.url.host}{r.url.path}?$filter={quote(flt)}&$skiptoken={nxt}"
        return reply({"value": [make(i) for i in page], **({"@odata.nextLink": link} if nxt else {})})

    def arm(self, r: httpx.Request) -> httpx.Response:
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        a, b = re.findall(r"\d{4}-\d\d-\d\dT[\d:]+Z", q["$filter"])
        page, nxt = self.cut(self.visible("activity", when(a), when(b) + 1, newest_first=True), q.get("$skipToken"))
        link = f"https://management.azure.com{r.url.path}?api-version=2015-04-01&$filter={quote(q['$filter'])}&$skipToken={nxt}"
        return reply({"value": [activity(i) for i in page], **({"nextLink": link} if nxt else {})})

    def o365(self, r: httpx.Request) -> httpx.Response:
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        path = r.url.path
        assert q["PublisherIdentifier"] == TENANT
        if path.endswith("/start"):
            already = q["contentType"] in self.started
            self.started.add(q["contentType"])
            return reply({"error": {"code": "AF20024", "message": "x"}}, 400) if already else reply({"status": "enabled"})
        if "/audit/" in path:
            ids = base64.urlsafe_b64decode(path.rsplit("/", 1)[-1] + "==").decode().split(",")
            by_id = {i.id: i for i in self.feeds.get("m365", [])}
            return reply([m365(by_id[x]) for x in ids])
        assert q["contentType"] in self.started
        a, b = when(q["startTime"]), when(q["endTime"])
        assert b - a <= 86400 and a >= self.now - 7 * 86400
        rows = [i for i in self.visible("m365", a, b)] if q["contentType"] == "Audit.SharePoint" else []
        page, nxt = self.cut(rows, q.get("nextPage"))
        blobs = [{"contentType": q["contentType"], "contentId": f"b{n}", "contentUri": "https://manage.office.com/api/v1.0/"
                  f"{TENANT}/activity/feed/audit/" + base64.urlsafe_b64encode(",".join(i.id for i in page[n:n + 3]).encode())
                  .decode().rstrip("=")} for n in range(0, len(page), 3)]
        res = reply(blobs)
        if nxt:
            res.headers["NextPageUri"] = str(r.url).split("&nextPage")[0] + f"&nextPage={nxt}"
        return res

    def log_analytics(self, r: httpx.Request) -> httpx.Response:
        kql = json.loads(r.content)["query"]
        a, b = re.findall(r"datetime\(([^)]+)\)", kql)[:2]
        skip, take = int(re.search(r"ala_row > (\d+)", kql)[1]), int(re.search(r"take (\d+)", kql)[1])
        rows = [i for i in self.feeds.get("table", []) if when(a) <= i.seen_from < when(b)][skip:skip + take]
        cols = ["TimeGenerated", "UserPrincipalName", "IPAddress", "ResultType", "AppDisplayName", "Category", "OriginalRequestId",
                "Status", "LocationDetails"]
        return reply({"tables": [{"name": "PrimaryResult", "columns": [{"name": c, "type": "string"} for c in cols], "rows": [
            [iso(i.at), "dana@example.com", "198.51.100.7", "0", "Office", "SignInLogs", i.id, '{"errorCode": 0}',
             '{"countryOrRegion": "DE"}'] for i in rows]}]})

    # --------------------------------------------------------------------------- Google
    def google_token(self, r: httpx.Request) -> httpx.Response:
        head, claims, sig = dict(parse_qsl(r.content.decode()))["assertion"].split(".")
        pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
        RSA.public_key().verify(pad(sig), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
        c = json.loads(pad(claims))
        assert c["aud"] == "https://oauth2.googleapis.com/token" and c["exp"] - c["iat"] == 3600
        return reply({"access_token": f"g|{c['scope']}|{c.get('sub', '')}", "expires_in": 3599})

    def gcp_logging(self, r: httpx.Request) -> httpx.Response:
        assert self.bearer(r, "g|https://www.googleapis.com/auth/logging.read|")
        b = json.loads(r.content)
        a, z = re.findall(r'"(\d{4}-\d\d-\d\dT[\d:]+Z)"', b["filter"])
        if err := self.expired(b.get("pageToken"), "INVALID_ARGUMENT"):
            return err
        rows = self.visible("gcp", when(a), when(z)) if "cloudaudit" in b["filter"] else []
        page, nxt = self.cut(rows, b.get("pageToken"))
        return reply({"entries": [gcp_audit(i) for i in page], **({"nextPageToken": nxt} if nxt else {})})

    def gcp_scc(self, r: httpx.Request) -> httpx.Response:
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        a, z = re.findall(r'"(\d{4}-\d\d-\d\dT[\d:]+Z)"', q["filter"])
        page, nxt = self.cut(self.visible("scc", when(a), when(z)), q.get("pageToken"))
        return reply({"listFindingsResults": [scc(i) for i in page], "nextPageToken": nxt or "", "totalSize": 5})

    def gworkspace(self, r: httpx.Request) -> httpx.Response:
        assert self.bearer(r, "g|https://www.googleapis.com/auth/admin.reports.audit.readonly|admin@example.com")
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        rows = self.visible("workspace", when(q["startTime"]), when(q["endTime"]), newest_first=True)
        page, nxt = self.cut(rows if r.url.path.endswith("/login") else [], q.get("pageToken"))
        return reply({"kind": "admin#reports#activities", "items": [workspace(i) for i in page], **({"nextPageToken": nxt} if nxt else {})})

    # ----------------------------------------------------------------------------- others
    def oci(self, r: httpx.Request) -> httpx.Response:
        auth = r.headers["authorization"]
        names = re.search(r'headers="([^"]+)"', auth)[1].split()
        target = r.url.raw_path.decode()
        text = "\n".join(f"{n}: {r.method.lower()} {target}" if n == "(request-target)" else f"{n}: {r.headers[n]}" for n in names)
        RSA.public_key().verify(base64.b64decode(re.search(r'signature="([^"]+)"', auth)[1]), text.encode(), padding.PKCS1v15(),
                                hashes.SHA256())
        assert abs(parsedate_to_datetime(r.headers["date"]).timestamp() - datetime.now(timezone.utc).timestamp()) < 300
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        if r.method == "GET":
            assert q["startTime"].endswith(":00Z") and q["endTime"].endswith(":00Z")
            page, nxt = self.cut(self.visible("oci", when(q["startTime"]), when(q["endTime"])), q.get("page"))
            return reply([oci(i) for i in page], **({"opc_next_page": nxt} if nxt else {}))
        b = json.loads(r.content)
        page, nxt = self.cut(self.visible("oci_flow", when(b["timeStart"]), when(b["timeEnd"])), q.get("page"))
        return reply({"results": [oci_flow(i) for i in page]}, **({"opc_next_page": nxt} if nxt else {}))

    def alibaba(self, r: httpx.Request) -> httpx.Response:
        h = r.headers
        want = sign_alibaba(r.method, str(r.url), {}, r.content, "LTAIexample", "ali-secret", action=h["x-acs-action"],
                            version=h["x-acs-version"], nonce=h["x-acs-signature-nonce"],
                            now=datetime.strptime(h["x-acs-date"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc))
        if want["authorization"] != h["authorization"]:
            return reply({"Code": "SignatureDoesNotMatch"}, 400)
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        if h["x-acs-action"] == "LookupEvents":
            page, nxt = self.cut(self.visible("alibaba", when(q["StartTime"]), when(q["EndTime"])), q.get("NextToken"))
            return reply({"Events": [alibaba(i) for i in page], **({"NextToken": nxt} if nxt else {})})
        rows = self.visible("alibaba_alert", 0, self.now + 1, newest_first=True)
        at = (int(q["CurrentPage"]) - 1) * 100
        return reply({"SuspEvents": [alibaba_alert(i) for i in rows[at:at + 100]], "TotalCount": len(rows)})

    def ibm(self, r: httpx.Request) -> httpx.Response:
        m = json.loads(r.content)["metadata"]
        rows = self.visible("ibm", when(m["start_date"]), when(m["end_date"]))[:m["limit"]]
        lines = [": ping", 'data: {"query_id":{"query_id":"q"}}']
        for n in range(0, len(rows), 4):
            lines.append("data: " + json.dumps({"result": {"results": [{"metadata": [{"key": "logid", "value": i.id}], "labels": [],
                                                                        "user_data": json.dumps({"message": ibm(i)})} for i in rows[n:n + 4]]}}))
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text="\n\n".join(lines) + "\n\n")

    def okta(self, r: httpx.Request) -> httpx.Response:
        if r.headers.get("authorization") != "SSWS okta-token":
            return reply({"errorCode": "E0000011"}, 401)
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        rows = sorted((i for i in self.feeds.get("okta", []) if i.seen_from <= self.now), key=lambda i: (i.seen_from, i.id))
        at = int(q["after"].split("-")[1]) if "after" in q else sum(1 for i in rows if i.at < when(q["since"]))
        if "after" in q and self.stale and self.rng.random() < self.stale:
            return reply({"errorCode": "E0000031"}, 400)
        page = rows[at:at + self.page]
        link = f"<https://example.okta.com/api/v1/logs?limit=1000&after=c-{at + len(page)}>; rel=\"next\""
        return httpx.Response(200, json=[okta(i) for i in page], headers=[("link", '<https://example.okta.com/api/v1/logs>; rel="self"'),
                                                                         ("link", link)])

    def github(self, r: httpx.Request) -> httpx.Response:
        q = dict(parse_qsl(urlsplit(str(r.url)).query))
        a, b = q["phrase"][len("created:"):].split("..")
        page, nxt = self.cut(self.visible("github", when(a), when(b)), q.get("after"))
        link = {"link": f'<https://api.github.com/organizations/1/audit-log?after={nxt}&per_page=100>; rel="next"'} if nxt else {}
        return httpx.Response(200, json=[github(i) for i in page], headers=link)


def gz(text: str) -> bytes:
    return gzip.compress(text.encode())
