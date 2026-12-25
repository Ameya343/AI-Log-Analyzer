"""Cloud connections: signing, the list of permitted calls, exactly-once reading, buckets, failures and credentials."""
from __future__ import annotations

import json
import random
import re
from datetime import datetime, timezone

import httpx
import pytest
from cloud_mock import FP, GOOGLE_JSON, NOW, PEM, SUB, TENANCY, TENANT, FakeCloud, Item, cloudtrail, gz, iso

from ala.cloud import objects
from ala.cloud.auth import AwsKeys, CloudAuthError, GoogleKey, load_rsa_key, sign_alibaba, sign_aws, sign_oci
from ala.cloud.client import READ_CALLS, CloudClient, CloudError
from ala.cloud.connectors import CLOUD_CONNECTORS, LOG_TABLES, words
from ala.cloud.kinds import AWS_POLICY, CLOUD_KINDS
from ala.config import ConnectorConfig
from ala.ingest import gate
from ala.ingest.connectors import Runner, build_connector
from ala.ingest.gate import NotALog
from ala.parsers import Normalizer, create_parser, known_source_types
from ala.parsers.cloud_auto import guess_type

AWS = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG", "regions": "eu-west-1"}
SETTINGS = {
    "aws": AWS,
    "azure": {"tenant_id": TENANT, "client_id": SUB, "client_secret": "s3cret"},
    "gcp": {"service_account_json": GOOGLE_JSON, "resources": "projects/demo-project"},
    "google_workspace": {"service_account_json": GOOGLE_JSON, "admin_email": "admin@example.com", "applications": "login"},
    "oci": {"region": "eu-frankfurt-1", "tenancy_ocid": TENANCY, "user_ocid": "ocid1.user.oc1..aaaaaaaademouser", "fingerprint": FP,
            "private_key": PEM},
    "alibaba": {"regions": "eu-central-1", "access_key_id": "LTAIexample", "access_key_secret": "ali-secret"},
    "ibm": {"region": "eu-de", "instance_id": TENANT, "api_key": "ibm-key"},
    "okta": {"url": "https://example.okta.com", "token": "okta-token"},
    "github": {"organization": "example", "token": "ghp_x"},
}
# connector, extra settings, the log in the stand-in, source type of its records
FEEDS = {
    "cloudtrail": ("aws", {}, "cloudtrail:eu-west-1", "aws_cloudtrail"),
    "guardduty": ("aws", {"cloudtrail": False, "guardduty": True}, "guardduty", "aws_guardduty"),
    "securityhub": ("aws", {"cloudtrail": False, "securityhub": True}, "securityhub", "aws_securityhub"),
    "cloudwatch": ("aws", {"cloudtrail": False, "log_groups": "/vpc/flow"}, "logs:/vpc/flow", "aws_vpcflow"),
    "signins": ("azure", {"directory_audits": False}, "signIns", "azure_signin"),
    "directory": ("azure", {"signins": False}, "directoryAudits", "azure_audit"),
    "risk": ("azure", {"signins": False, "directory_audits": False, "risk": True}, "riskDetections", "entra_risk"),
    "defender": ("azure", {"signins": False, "directory_audits": False, "defender": True}, "alerts_v2", "ms_defender"),
    "activity": ("azure", {"signins": False, "directory_audits": False, "subscription_ids": SUB}, "activity", "azure_activity"),
    "m365": ("azure", {"m365": True, "signins": False}, "m365", "m365"),
    "table": ("azure", {"signins": False, "directory_audits": False, "workspace_id": TENANT, "log_tables": "SigninLogs"}, "table", "azure"),
    "gcp": ("gcp", {}, "gcp", "gcp_audit"),
    "scc": ("gcp", {"audit": False, "scc": True, "organization_id": "1"}, "scc", "gcp_scc"),
    "workspace": ("google_workspace", {}, "workspace", "google_workspace"),
    "oci": ("oci", {}, "oci", "oci_audit"),
    "oci_flow": ("oci", {"audit": False, "log_scopes": f"{TENANCY}/ocid1.loggroup.oc1.fra.aaaaaaaagroup"}, "oci_flow", "oci"),
    "alibaba": ("alibaba", {}, "alibaba", "alibaba"),
    "alibaba_alerts": ("alibaba", {"actiontrail": False, "security_center": True}, "alibaba_alert", "alibaba_sas"),
    "ibm": ("ibm", {}, "ibm", "ibm"),
    "okta": ("okta", {}, "okta", "okta"),
    "github": ("github", {}, "github", "github"),
}


class Store:
    def __init__(self) -> None:
        self.saved: dict[str, str] = {}

    def get_checkpoint(self, cid):
        return json.loads(self.saved[cid]) if cid in self.saved else None

    def set_checkpoint(self, cid, tenant, state) -> None:
        self.saved[cid] = json.dumps(state)              # as the database does: only JSON survives


def connect(kind: str, cloud: FakeCloud, store=None, **extra):
    cfg = ConnectorConfig(id=f"c-{kind}", type=kind, params={**SETTINGS[kind], **extra})
    conn = build_connector(cfg, store or Store(), None, cloud.transport())
    conn.clock = lambda: cloud.now
    return conn


def fill(rng: random.Random, n: int, start: float, end: float, late: float) -> list[Item]:
    """Whole seconds, because that is what the vendors' time filters see."""
    out = []
    for k in range(n):
        at = float(int(rng.uniform(start, end)))
        out.append(Item(f"id-{k:05d}", at, at + rng.choice([0, 1, rng.uniform(0, late)])))
    return out


def ident(rec) -> str:
    text = rec.payload if isinstance(rec.payload, str) else json.dumps(rec.payload)
    m = re.search(r"id-\d{5}", text) or re.search(r"id-\d{5}", rec.raw_event_id or "")
    return m.group(0) if m else "id-00" + re.search(r" 4(\d{3}) 443 ", text).group(1)


def drain(conn, cloud: FakeCloud, polls: int = 12) -> list:
    out = []
    for _ in range(polls):
        out += conn.poll()
        conn.commit()
        cloud.now += 61
    return out


# ---------------------------------------------------------------------------- signing
def test_signatures_match_the_vendors_published_examples():
    h = sign_alibaba("POST", "https://ecs.cn-shanghai.aliyuncs.com/?ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd"
                     "&RegionId=cn-shanghai", {}, b"", "YourAccessKeyId", "YourAccessKeySecret", action="RunInstances",
                     version="2014-05-26", nonce="3156853299f313e23d1673dc12e1703d", now=datetime(2023, 10, 26, 10, 22, 32, tzinfo=timezone.utc))
    assert h["authorization"].endswith("Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0")
    k, day = AwsKeys("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), datetime(2013, 5, 24, tzinfo=timezone.utc)
    h = sign_aws("GET", "https://examplebucket.s3.amazonaws.com/test.txt", {"Range": "bytes=0-9"}, b"", k, region="us-east-1", service="s3", now=day)
    assert h["authorization"].endswith("f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")
    h = sign_aws("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", {}, b"", k, region="us-east-1", service="s3", now=day)
    assert h["authorization"].endswith("34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")
    h = sign_aws("GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
                 {"content-type": "application/x-www-form-urlencoded; charset=utf-8"}, b"",
                 AwsKeys("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), region="us-east-1", service="iam",
                 now=datetime(2015, 8, 30, 12, 36, tzinfo=timezone.utc))
    assert h["authorization"].endswith("5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7")


def test_oracle_signature_has_the_documented_form():
    body = b'{"a": 1}'
    h = sign_oci("POST", "https://logging.eu-frankfurt-1.oci.oraclecloud.com/20190909/search?limit=5", {}, body, key=load_rsa_key(PEM),
                 key_id="t/u/f", now=datetime(2014, 1, 5, 21, 31, 40, tzinfo=timezone.utc))
    assert h["date"] == "Sun, 05 Jan 2014 21:31:40 GMT" and h["content-length"] == "8"
    assert h["authorization"].startswith('Signature version="1",headers="date (request-target) host content-length content-type '
                                         'x-content-sha256",keyId="t/u/f",algorithm="rsa-sha256",signature="')


@pytest.mark.parametrize("text", ["", "x", "{}", "[]", '{"type":"service_account"}', '{"type":"authorized_user","refresh_token":"x"}',
                                  json.dumps({**json.loads(GOOGLE_JSON), "client_email": "a@evil.example"}),
                                  json.dumps({**json.loads(GOOGLE_JSON), "private_key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----"})])
def test_a_wrong_google_key_is_refused_without_quoting_it(text):
    with pytest.raises(CloudAuthError) as exc:
        GoogleKey.parse(text)
    assert "AAAA" not in str(exc.value) and "refresh" not in str(exc.value)


def test_keys_survive_a_form_that_removes_line_breaks():
    assert load_rsa_key(" ".join(PEM.split("\n"))).key_size == 2048
    assert load_rsa_key(PEM.replace("\n", "\\n")).key_size == 2048


# ------------------------------------------------------------------------ permitted calls
GOOD = [
    ("aws", "GET", "https://s3.eu-west-1.amazonaws.com/logs-bucket?list-type=2", "ListObjectsV2"),
    ("aws", "POST", "https://logs.eu-west-1.amazonaws.com/", "Logs_20140328.FilterLogEvents"),
    ("aws", "GET", "https://guardduty.eu-west-1.amazonaws.com/detector", ""),
    ("azure", "GET", "https://graph.microsoft.com/v1.0/auditLogs/signIns?$top=5", ""),
    ("azure", "GET", f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/subscriptions/content?x=1", ""),
    ("gcp", "POST", "https://logging.googleapis.com/v2/entries:list", ""),
    ("oci", "GET", "https://audit.eu-frankfurt-1.oraclecloud.com/20190901/auditEvents?page=2", ""),
    ("alibaba", "POST", "https://actiontrail.eu-central-1.aliyuncs.com/?a=1", "LookupEvents"),
    ("ibm", "POST", f"https://{TENANT}.api.eu-de.logs.cloud.ibm.com/v1/query", ""),
    ("okta", "GET", "https://example.okta.com/api/v1/logs?limit=1", ""),
    ("github", "GET", "https://api.github.com/orgs/example/audit-log", ""),
]
WRITES = [
    ("aws", "POST", "https://cloudtrail.eu-west-1.amazonaws.com/", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.DeleteTrail"),
    ("aws", "POST", "https://cloudtrail.eu-west-1.amazonaws.com/", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.StopLogging"),
    ("aws", "POST", "https://logs.eu-west-1.amazonaws.com/", "Logs_20140328.DeleteLogGroup"),
    ("aws", "POST", "https://iam.amazonaws.com/", "CreateUser"), ("aws", "POST", "https://ec2.eu-west-1.amazonaws.com/", ""),
    ("aws", "POST", "https://sts.eu-west-1.amazonaws.com/", "GetFederationToken"),
    ("aws", "PUT", "https://s3.eu-west-1.amazonaws.com/logs-bucket/key", "PutObject"),
    ("aws", "DELETE", "https://s3.eu-west-1.amazonaws.com/logs-bucket/key", "DeleteObject"),
    ("aws", "POST", "https://guardduty.eu-west-1.amazonaws.com/detector/" + "a" * 32 + "/findings/archive", ""),
    ("aws", "DELETE", "https://guardduty.eu-west-1.amazonaws.com/detector/" + "a" * 32, ""),
    ("aws", "PATCH", "https://securityhub.eu-west-1.amazonaws.com/findings/batchupdate", ""),
    ("azure", "GET", "https://graph.microsoft.com/v1.0/users", ""), ("azure", "GET", "https://graph.microsoft.com/v1.0/me/messages", ""),
    ("azure", "PATCH", "https://graph.microsoft.com/v1.0/security/alerts_v2/1", ""),
    ("azure", "DELETE", f"https://management.azure.com/subscriptions/{SUB}/resourceGroups/x", ""),
    ("azure", "GET", f"https://management.azure.com/subscriptions/{SUB}/providers/Microsoft.KeyVault/vaults", ""),
    ("azure", "POST", f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed/subscriptions/stop", ""),
    ("gcp", "POST", "https://logging.googleapis.com/v2/entries:write", ""), ("gcp", "GET", "https://storage.googleapis.com/b/x/o", ""),
    ("gcp", "DELETE", "https://logging.googleapis.com/v2/projects/p/logs/x", ""),
    ("gcp", "GET", "https://admin.googleapis.com/admin/directory/v1/users", ""),
    ("oci", "PUT", "https://audit.eu-frankfurt-1.oraclecloud.com/20190901/configuration", ""),
    ("oci", "GET", "https://iaas.eu-frankfurt-1.oraclecloud.com/20160918/instances", ""),
    ("alibaba", "POST", "https://actiontrail.eu-central-1.aliyuncs.com/", "StopLogging"),
    ("alibaba", "POST", "https://ecs.eu-central-1.aliyuncs.com/", "RunInstances"),
    ("ibm", "POST", f"https://{TENANT}.api.eu-de.logs.cloud.ibm.com/v1/policies", ""), ("ibm", "GET", "https://iam.cloud.ibm.com/v1/apikeys", ""),
    ("okta", "GET", "https://example.okta.com/api/v1/users", ""), ("okta", "POST", "https://example.okta.com/api/v1/logs", ""),
    ("github", "GET", "https://api.github.com/repos/example/x/contents/y", ""), ("github", "DELETE", "https://api.github.com/orgs/example/audit-log", ""),
]


def _refused(vendor, method, url, operation=""):
    sent = []
    c = CloudClient(vendor, httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json={})))
    signed = []
    with pytest.raises(NotALog):
        c.request(method, url, operation=operation, sign=lambda m, u, h, b: signed.append(u) or h)
    assert not sent and not signed                        # refused before credentials were attached


@pytest.mark.parametrize("vendor,method,url,operation", GOOD)
def test_log_reading_calls_are_permitted(vendor, method, url, operation):
    CloudClient(vendor, httpx.MockTransport(lambda r: httpx.Response(200))).find(method, url, operation)


@pytest.mark.parametrize("vendor,method,url,operation", WRITES)
def test_every_other_call_is_refused(vendor, method, url, operation):
    _refused(vendor, method, url, operation)


def _twisted():
    for vendor, method, url, op in GOOD:
        host = url.split("/")[2]
        path = url[len("https://") + len(host):]
        for name, bad in {
            "http": f"http://{host}{path}", "port": f"https://{host}:8443{path}", "user": f"https://evil@{host}{path}",
            "suffix": f"https://{host}.evil.example{path}", "prefix": f"https://evil.example/{host}{path}",
            "dash": f"https://evil-{host.replace('.', '-')}.example{path}", "at": f"https://{host}@evil.example{path}",
            "backslash": f"https://evil.example\\@{host}{path}", "fragment": f"https://evil.example#{host}{path}",
            "up": f"https://{host}/x/../..{path}", "metadata": f"https://169.254.169.254{path}", "local": f"https://localhost{path}",
            "newline": f"https://{host}{path}\r\nx: y", "space": f"https://{host} {path}", "upper": f"HTTPS://{host}.{path}",
            "double": f"https://{host}/{path}", "more": f"https://{host}{path.split('?')[0]}/more/x",
        }.items():
            yield pytest.param(vendor, method, bad, op, id=f"{vendor}-{path[:14]}-{name}")
        for m in ("PUT", "DELETE", "PATCH", "POST" if method == "GET" else "GET", "HEAD", "OPTIONS"):
            yield pytest.param(vendor, m, url, op, id=f"{vendor}-{path[:14]}-{m}")


@pytest.mark.parametrize("vendor,method,url,operation", list(_twisted()))
def test_a_changed_address_or_method_is_refused(vendor, method, url, operation):
    if vendor == "aws" and "logs-bucket" in url and url.endswith("/more/x"):
        operation = "ListObjectsV2"                      # an object below the bucket is another operation
    _refused(vendor, method, url, operation)


def test_every_permitted_call_names_one_vendor_and_no_vendor_accepts_anothers():
    for vendor, method, url, op in GOOD:
        for other in READ_CALLS:
            if other != vendor:
                with pytest.raises(NotALog):
                    CloudClient(other, httpx.MockTransport(lambda r: httpx.Response(200))).find(method, url, op)


@pytest.mark.parametrize("answer,why", [
    (httpx.Response(302, headers={"location": "https://evil.example"}), "redirect"),
    (httpx.Response(200, text="<html>", headers={"content-type": "text/html"}), "text/html"),
    (httpx.Response(200, text="not json", headers={"content-type": "application/json"}), "JSON"),
    (httpx.Response(200, json=[1, 2]), "expected list"),
    (httpx.Response(200, json={"entries": "x"}), "expected list"),
    (httpx.Response(200, json={"entries": [], "nextPageToken": {"$ne": 1}}), "page position"),
    (httpx.Response(200, json={"entries": [], "nextPageToken": "a\nb"}), "page position"),
])
def test_an_answer_that_is_not_logs_is_refused(answer, why):
    cloud = FakeCloud()
    c = connect("gcp", cloud)
    inner = cloud.handle
    c.client.http = httpx.Client(transport=httpx.MockTransport(lambda r: answer if "logging" in r.url.host else inner(r)))
    c.client.http.headers["user-agent"] = "ala-log-reader"
    assert c.poll() == [] and c.feeds[0].problem and why in c.feeds[0].problem


def test_a_huge_answer_stops_at_the_limit(monkeypatch):
    monkeypatch.setattr(gate, "MAX_RESPONSE_BYTES", 2000)
    c = CloudClient("github", httpx.MockTransport(lambda r: httpx.Response(200, json=["x" * 5000])))
    with pytest.raises(NotALog, match="larger"):
        c.request("GET", "https://api.github.com/orgs/example/audit-log")


# --------------------------------------------------------------------------- exactly once
@pytest.mark.parametrize("seed", range(3))
@pytest.mark.parametrize("feed", FEEDS)
def test_every_event_arrives_exactly_once(feed, seed):
    """Events come late, pages are small, links expire, the service throttles, and ALA is stopped now and then before the
    engine has confirmed a batch. In the end each event was delivered, and confirmed only once."""
    kind, extra, name, source_type = FEEDS[feed]
    rng = random.Random(f"{feed}/{seed}")
    late = {"cloudwatch": 200, "oci_flow": 200, "gcp": 200, "guardduty": 500, "securityhub": 500, "scc": 500, "defender": 500,
            "alibaba_alerts": 400, "ibm": 200, "okta": 0, "github": 400}.get(feed, 800)
    cloud = FakeCloud(rng=random.Random(seed), page=rng.choice([3, 7, 50]), throttle=0.08, stale=0.0 if seed == 0 else 0.1)
    events = fill(rng, rng.choice([40, 90]), NOW - 3000, NOW + 5000, late)
    cloud.feeds[name] = events
    store = Store()
    conn = connect(kind, cloud, store, **extra)
    got: list[str] = []
    while cloud.now < NOW + 5000 + 2 * late + 9000:
        records = conn.poll(limit=rng.choice([5, 60, 2000]))
        if records and rng.random() < 0.1:               # a crash before the batch was processed: nothing was confirmed
            conn = connect(kind, cloud, store, **extra)
        else:
            assert all(r.source_type == source_type for r in records), {r.source_type for r in records}
            got += [ident(r) for r in records]
            conn.commit()
        cloud.now += rng.choice([1, 5, 31, 130]) if records else rng.choice([31, 130, 400])
    assert sorted(got) == sorted(i.id for i in events)
    assert not conn.problems, conn.problems
    assert len(json.dumps(store.saved)) < 60_000


@pytest.mark.parametrize("feed", FEEDS)
def test_records_are_understood_by_their_parser(feed):
    kind, extra, name, source_type = FEEDS[feed]
    cloud = FakeCloud()
    cloud.feeds[name] = fill(random.Random(3), 12, NOW - 3000, NOW - 1500, 0)
    records = drain(connect(kind, cloud, **extra), cloud)
    assert len(records) == 12
    res = Normalizer().normalize([gate.admit(r) for r in records])
    assert not res.failures and len(res.events) == 12
    for ev in res.events:
        assert ev["cloud"]["provider"] in ("aws", "azure", "gcp", "oci", "alibaba", "ibm") or ev["ala"]["product"] in (
            "okta", "github", "m365", "gcp"), ev
        assert abs(datetime.fromisoformat(ev["@timestamp"].replace("Z", "+00:00")).timestamp() - NOW) < 3100
    assert len({ev["event"]["id"] for ev in res.events}) == 12


@pytest.mark.parametrize("feed", FEEDS)
def test_recognised_without_a_source_type(feed):
    """The automatic source type gives the same event as the named one."""
    kind, extra, name, source_type = FEEDS[feed]
    cloud = FakeCloud()
    cloud.feeds[name] = fill(random.Random(3), 2, NOW - 3000, NOW - 1500, 0)
    records = drain(connect(kind, cloud, **extra), cloud)
    assert len(records) == 2
    for r in records:
        for payload in (r.payload, json.dumps(r.payload) if not isinstance(r.payload, str) else r.payload):
            assert guess_type(payload)
            named, auto = create_parser(source_type).parse(r), create_parser("cloud").parse(type(r)(
                r.tenant, r.source_id, "cloud", payload, r.received_at, r.raw_event_id, r.meta))
            strip = lambda e: {k: v for k, v in e["ala"].items() if k not in ("source", "native")}  # noqa: E731
            assert [strip(e) for e in named] == [strip(e) for e in auto] and named[0]["event"]["action"] == auto[0]["event"]["action"]


# ------------------------------------------------------------------------------ buckets
def _bucket_files(rng: random.Random, start: float, end: float) -> dict[str, tuple[bytes, float]]:
    out, n = {}, 0
    t = start
    while t < end:
        day = datetime.fromtimestamp(t, timezone.utc)
        for region in ("eu-west-1", "us-east-1"):
            rows = [cloudtrail(Item(f"id-{(n := n + 1):05d}", t - 60, t)) for _ in range(rng.randint(1, 4))]
            key = (f"AWSLogs/123456789012/CloudTrail/{region}/{day:%Y/%m/%d}/123456789012_CloudTrail_{region}_{day:%Y%m%dT%H%M}Z_"
                   f"{rng.randrange(10 ** 9)}.json.gz")
            out[key] = (gz(json.dumps({"Records": rows})), float(int(t + rng.uniform(0, 600))))
        out[f"AWSLogs/123456789012/CloudTrail-Digest/eu-west-1/{day:%Y/%m/%d}/d{t}.json.gz"] = (gz('{"digest": 1}'), t)
        rows = [f"{(n := n + 1)}" for _ in range(3)]
        lines = ["version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"]
        lines += [f"2 123456789012 eni-1 10.0.0.5 203.0.113.9 4{int(x) % 1000:03d} 443 6 5 {x} {int(t)} {int(t) + 9} ACCEPT OK" for x in rows]
        out[f"AWSLogs/123456789012/vpcflowlogs/eu-west-1/{day:%Y/%m/%d}/x_{day:%H%M}_{rng.randrange(10 ** 6)}.log.gz"] = (gz("\n".join(lines)), float(int(t + 30)))
        out[f"access/{day:%Y-%m-%d-%H-%M-%S}-{rng.randrange(10 ** 9):09X}"] = (
            (f'{"a" * 64} site [{day:%d/%b/%Y:%H:%M:%S} +0000] 198.51.100.7 - {n:016d} REST.GET.OBJECT a.txt "GET /a.txt HTTP/1.1" 200 '
             f'- 5 5 9 8 "-" "curl/8" -').encode(), float(int(t)))
        t += rng.uniform(900, 7000)
    return out


@pytest.mark.parametrize("seed", range(6))
def test_bucket_files_are_read_exactly_once(seed):
    rng = random.Random(seed)
    cloud = FakeCloud(rng=random.Random(seed), page=rng.choice([6, 25, 1000]), throttle=0.03)
    cloud.objects = _bucket_files(rng, NOW - 3000, NOW + 100_000)            # over midnight
    want = {k: v for k, v in cloud.objects.items() if "Digest" not in k}
    store = Store()
    conn = connect("aws", cloud, store, cloudtrail=False, s3_locations="logs-bucket")
    got = 0
    while cloud.now < NOW + 100_000 + 5000:
        records = conn.poll(limit=rng.choice([10, 2000]))
        if records and rng.random() < 0.1:
            conn = connect("aws", cloud, store, cloudtrail=False, s3_locations="logs-bucket")
            continue
        got += len(records)
        types = {r.source_type for r in records}
        assert types <= {"aws_cloudtrail", "aws_vpcflow", "aws_s3_access"}
        assert not Normalizer().normalize(records).failures
        conn.commit()
        cloud.now += 61 if records else rng.choice([61, 900, 2500])
    expected = sum(len(list(objects.records(b, k, None))) for k, (b, _) in want.items())
    assert got == expected and not conn.problems and not conn.refused


@pytest.mark.parametrize("key,body,reason", [
    ("a/2026/12/24/x.gz", b"\x1f\x8b\x08\x00broken", "incomplete|damaged"), ("a/2026/12/24/x.gz", gz("x" * 500)[:-12], "incomplete|damaged"),
    ("a/2026/12/24/x", b"PAR1\x00\x00", "no plain log lines"), ("a/2026/12/24/x.json", b'{"a": 1} {"b"', "broken JSON"),
    ("a/2026/12/24/x.json", b"[" * 200_000, "broken JSON"),
])
def test_files_that_are_not_logs_are_refused(key, body, reason):
    with pytest.raises(NotALog, match=reason):
        list(objects.records(body, key, None))


def test_an_unpacking_bomb_is_refused(monkeypatch):
    monkeypatch.setattr(objects, "MAX_UNPACKED", 100_000)
    with pytest.raises(NotALog, match="too large after unpacking"):
        list(objects.records(gz("a line\n" * 50_000), "x.gz", None))
    assert len(list(objects.records(gz("one\n") + gz("two\n"), "x.gz", None))) == 2          # several members are normal


def test_a_listing_with_entities_is_refused():
    evil = b'<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><ListBucketResult><Contents><Key>&a;</Key></Contents></ListBucketResult>'
    for body in (evil, b"<Error/>", b"", b"{}"):
        with pytest.raises(NotALog):
            objects.parse_listing(body)


@pytest.mark.parametrize("leaf,key,want", [
    ("p/", "p/2026/12/24/a.gz", "p/2026/12/23/"), ("p/", "p/year=2026/month=12/day=24/a", "p/year=2026/month=12/day=23/"),
    ("cf/", "cf/E2EXAMPLE.2026-12-24-05.a1.gz", "cf/E2EXAMPLE.2026-12-23"), ("s/", "s/2026-12-24-01-02-03-ABC", "s/2026-12-23"),
    ("d/", "d/dt=2026-12-24/part-0", "d/dt=2026-12-23"), ("n/", "n/app.log", ""), ("q", "q/2026/12/24/x", "q/2026/12/23/"),
])
def test_where_a_dated_folder_is_continued(leaf, key, want):
    head = objects.date_head(leaf, key)
    assert objects.start_after(leaf, head, NOW - 86400) == want


def test_firehose_and_subscription_files():
    one, two = cloudtrail(Item("id-00001", NOW, NOW)), cloudtrail(Item("id-00002", NOW, NOW))
    joined = (json.dumps(one) + json.dumps(two)).encode()
    assert [t for t, _ in objects.records(joined, "f/2026/12/24/05/x", None)] == ["aws_cloudtrail"] * 2
    sub = json.dumps({"messageType": "DATA_MESSAGE", "logGroup": "/vpc", "logEvents": [{"id": "1", "message": json.dumps(one)}]}).encode()
    assert [t for t, _ in objects.records(sub, "x", None)] == ["aws_cloudtrail"]
    assert not list(objects.records(b'{"messageType":"CONTROL_MESSAGE","logGroup":"","logEvents":[{"message":"x"}]}', "x", None))


# --------------------------------------------------------------------------- one bad feed
def test_a_feed_without_permission_does_not_stop_the_others():
    cloud = FakeCloud(denied={"guardduty"})
    cloud.feeds["cloudtrail:eu-west-1"] = fill(random.Random(1), 5, NOW - 2000, NOW - 1500, 0)
    c = connect("aws", cloud, guardduty=True)
    assert len(c.poll()) == 5
    said = c.take_problems()
    assert len(said) == 1 and "GuardDuty (eu-west-1): HTTP 403 AccessDeniedException" in said[0]
    assert "ListDetectors" in said[0] and "SECRET DETAIL" not in said[0]
    for _ in range(20):                                  # the same reason is said once, and asked for ever less often
        cloud.now += 100
        c.poll()
    assert not c.take_problems()
    assert sum("guardduty" in u for _, u in cloud.requests) < 8
    cloud.denied.clear()
    cloud.feeds["guardduty"] = fill(random.Random(2), 3, NOW - 100, NOW, 0)
    cloud.now += 1000
    assert len(c.poll()) == 3


def test_throttling_waits_and_is_not_reported_as_a_fault():
    cloud = FakeCloud(throttle=1.0)
    c = connect("github", cloud)
    assert c.poll() == [] and not c.problems and c.feeds[0].next_at > cloud.now
    before = len(cloud.requests)
    assert c.poll() == [] and len(cloud.requests) == before             # waits before it asks again


def test_check_reports_each_log():
    cloud = FakeCloud(denied={"guardduty"})
    res = connect("aws", cloud, guardduty=True, securityhub=True).check()
    by = {r["feed"]: r["ok"] for r in res}
    assert by == {"CloudTrail (eu-west-1)": True, "CloudTrail (us-east-1)": True, "GuardDuty (eu-west-1)": False,
                  "Security Hub (eu-west-1)": True}


def test_role_is_assumed_and_renewed():
    cloud = FakeCloud()
    cloud.feeds["cloudtrail:eu-west-1"] = fill(random.Random(1), 9, NOW - 2000, NOW + 9000, 0)
    c = connect("aws", cloud, role_arn="arn:aws:iam::123456789012:role/ala-log-reader", external_id="ext-1")
    n = 0
    for _ in range(60):
        n += len(c.poll())
        c.commit()
        cloud.now += 200
    assert n == 9
    assert sum("sts." in u for _, u in cloud.requests) == 4                  # once an hour, not for every request


def test_wrong_secret_is_explained_without_showing_anything():
    c = connect("azure", FakeCloud(), client_secret="wrong-secret-value")
    c.poll()
    said = " ".join(c.take_problems())
    assert "HTTP 401 invalid_client: the credentials were rejected" in said
    assert "wrong-secret-value" not in said and "SECRET DETAIL" not in said


def test_secrets_are_in_no_repr_and_no_log(caplog):
    cloud = FakeCloud(denied={"cloudtrail"})
    c = connect("aws", cloud)
    with caplog.at_level("DEBUG"):
        c.poll()
    everything = caplog.text + repr(c.static) + repr(c.feeds) + " ".join(u for _, u in cloud.requests)
    assert AWS["secret_access_key"] not in everything
    assert PEM[40:80] not in repr(GoogleKey.parse(GOOGLE_JSON))


def test_next_page_links_to_another_host_are_refused():
    for kind, extra, key in (("azure", {"directory_audits": False}, "@odata.nextLink"),
                             ("azure", {"signins": False, "directory_audits": False, "subscription_ids": SUB}, "nextLink")):
        cloud = FakeCloud()
        c = connect(kind, cloud, **extra)
        inner = cloud.handle
        seen = []

        def handle(r, inner=inner, key=key, seen=seen):
            seen.append(r.url.host)
            return inner(r) if "login" in r.url.host else httpx.Response(200, json={"value": [], key: "https://evil.example/v1.0/x?a=1"})
        c.client.http = httpx.Client(transport=httpx.MockTransport(handle))
        c.poll()
        assert "evil.example" not in seen and "somewhere else" in c.feeds[0].problem


def test_audit_content_at_another_address_is_not_fetched():
    cloud = FakeCloud()
    c = connect("azure", cloud, m365=True, signins=False, directory_audits=False)
    inner, seen = cloud.handle, []

    def handle(r):
        seen.append(r.url.host)
        if r.url.path.endswith("/content"):
            return httpx.Response(200, json=[{"contentUri": "https://evil.example/api"}, {"contentUri": f"https://manage.office.com/api/v1.0/{TENANT}/other"}])
        return inner(r)
    c.client.http = httpx.Client(transport=httpx.MockTransport(handle))
    c.poll()
    assert "evil.example" not in seen and c.refused["audit content at another address"] >= 1


# ------------------------------------------------------------------------------ settings
@pytest.mark.parametrize("kind,change", [
    ("aws", {"regions": ""}), ("aws", {"regions": "eu-west-1.evil.example/"}), ("aws", {"regions": "eu-west-1#"}), ("aws", {"access_key_id": "x"}),
    ("aws", {"secret_access_key": ""}), ("aws", {"role_arn": "arn:aws:iam::1:user/x"}), ("aws", {"log_groups": "a b"}),
    ("aws", {"log_groups": "group=nonsense"}), ("aws", {"s3_locations": "../etc"}), ("aws", {"s3_locations": "Bucket/x"}),
    ("aws", {"s3_locations": "bucket/../x"}), ("aws", {"cloudtrail": False}), ("aws", {"external_id": "a\nb"}),
    ("aws", {"log_groups": "x, x"}),
    ("azure", {"tenant_id": "common"}), ("azure", {"tenant_id": f"{TENANT}/../x"}), ("azure", {"client_id": ""}), ("azure", {"cloud": "mars"}),
    ("azure", {"log_tables": "SigninLogs"}), ("azure", {"workspace_id": TENANT, "log_tables": "Usage"}),
    ("azure", {"workspace_id": TENANT, "log_tables": "SigninLogs | union *"}), ("azure", {"subscription_ids": "x"}),
    ("azure", {"cloud": "china", "m365": True}),
    ("gcp", {"resources": ""}), ("gcp", {"resources": "projects/x y"}), ("gcp", {"resources": 'projects/a" OR "'}), ("gcp", {"service_account_json": "{}"}),
    ("gcp", {"scc": True}), ("gcp", {"audit": False}), ("google_workspace", {"admin_email": "x"}), ("google_workspace", {"applications": "../users"}),
    ("oci", {"region": "x"}), ("oci", {"fingerprint": "zz"}), ("oci", {"private_key": "x"}), ("oci", {"log_scopes": 'x" | delete'}),
    ("oci", {"tenancy_ocid": 'a",algorithm="none'}), ("alibaba", {"regions": "eu-central-1.evil.example#"}), ("alibaba", {"access_key_secret": ""}),
    ("ibm", {"instance_id": "x"}), ("ibm", {"region": "eu-de.evil"}), ("okta", {"url": "https://example.okta.com.evil.example"}),
    ("okta", {"url": "http://example.okta.com"}), ("okta", {"url": "https://evil.example/x.okta.com"}), ("okta", {"token": ""}),
    ("github", {"organization": "a/b"}), ("github", {"host": "evil.example"}), ("github", {"host": "api.github.com.evil.example"}),
])
def test_wrong_settings_are_refused_at_the_start(kind, change):
    with pytest.raises((NotALog, CloudAuthError)):
        build_connector(ConnectorConfig(id="c", type=kind, params={**SETTINGS[kind], **change}), Store(), None, FakeCloud().transport())


def test_every_kind_has_a_connector_and_the_same_fields():
    assert {k.kind.split(".", 1)[1] for k in CLOUD_KINDS} == set(CLOUD_CONNECTORS) == set(SETTINGS)
    for k in CLOUD_KINDS:
        names = {f.name for f in k.fields}
        assert set(SETTINGS[k.kind.split(".", 1)[1]]) <= names | {"timeout"}
        assert k.guide and len(names) == len(k.fields)
    assert set(LOG_TABLES.values()) <= set(known_source_types())


def test_the_recommended_aws_policy_only_reads():
    actions = [a for s in AWS_POLICY["Statement"] for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])]
    assert actions and all(re.fullmatch(r"\w+:(Get|List|Lookup|Filter)\w+", a) for a in actions) and not any("*" in a for a in actions)


def test_words():
    assert words(" a, b\n c;; ") == ["a", "b", "c"] and words(None) == []


# --------------------------------------------------------------------------- through the runner
def test_cloud_logs_reach_the_engine_and_faults_the_health_page(ctx):
    cloud = FakeCloud(denied={"guardduty"}, page=50)
    cloud.feeds["cloudtrail:eu-west-1"] = fill(random.Random(1), 20, NOW - 2000, NOW - 1500, 0)
    cfg = ConnectorConfig(id="aws-main", type="aws", tenant="default", params={**AWS, "guardduty": True})
    conn = build_connector(cfg, ctx.store, None, cloud.transport())
    conn.clock = lambda: cloud.now
    r = Runner(ctx, [conn])
    assert r.run_once() == 20
    cloud.now += 100
    assert r.run_once() == 0
    q = ctx.store.list_quarantine("default")
    assert any("GuardDuty" in str(x) and "403" in str(x) for x in q)
    again = build_connector(cfg, ctx.store, None, cloud.transport())          # after a restart it goes on where it stopped
    again.clock = lambda: cloud.now
    cloud.now += 100
    assert again.poll() == []


def test_errors_never_carry_the_answer():
    e = CloudError(403, "AccessDenied")
    assert str(e) == "HTTP 403 AccessDenied: no permission" and not e.throttled and CloudError(429).throttled
    assert iso(NOW) == "2026-12-24T12:00:00Z"
