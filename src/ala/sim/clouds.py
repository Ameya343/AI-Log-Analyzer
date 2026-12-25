"""Cloud side of the simulated organisation: normal work at eight vendors and one attacker who moves between them.

The normal part has everything that looks suspicious on its own but is somebody's job: deployments, a new colleague, a
backup job that lists and copies, a rejected sign-in, a firewall change for the office address.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from ..util.timeutil import to_iso

if TYPE_CHECKING:
    from .generator import SimRecord, Simulator

ATTACKER, VICTIM = "203.0.113.140", "nadia"
OFFICE = "192.0.2.10"
TENANCY = "ocid1.tenancy.oc1..aaaacorp"
_SUB = "0f0f0f0f-1111-4222-8333-444455556666"


def _z(ts: datetime) -> str:
    return to_iso(ts).replace(".000Z", "Z")


def okta(ts: datetime, uid: str, kind: str, user: str, ip: str, result: str = "SUCCESS", target: list[dict] | None = None) -> dict:
    return {"uuid": uid, "published": to_iso(ts), "eventType": kind, "displayMessage": kind, "severity": "INFO",
            "outcome": {"result": result}, "actor": {"id": f"00u{user}", "type": "User", "alternateId": f"{user}@corp.com",
                                                     "displayName": user},
            "client": {"ipAddress": ip, "userAgent": {"rawUserAgent": "Mozilla/5.0"}}, "target": target or []}


def gcp(ts: datetime, uid: str, service: str, method: str, who: str, ip: str, request: dict | None = None,
        log: str = "activity", kind: str = "project") -> dict:
    return {"insertId": uid, "timestamp": _z(ts), "logName": f"projects/corp-prod/logs/cloudaudit.googleapis.com%2F{log}",
            "resource": {"type": kind, "labels": {"project_id": "corp-prod"}}, "severity": "NOTICE", "protoPayload": {
                "@type": "type.googleapis.com/google.cloud.audit.AuditLog", "serviceName": service, "methodName": method,
                "authenticationInfo": {"principalEmail": who}, "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": "gcloud"},
                "resourceName": "projects/corp-prod", "request": request or {}}}


def azure(ts: datetime, uid: str, op: str, who: str, ip: str, rid: str = "providers/x", props: dict | None = None) -> dict:
    return {"time": _z(ts), "category": "Administrative", "operationName": op, "resultType": "Success", "correlationId": uid,
            "eventDataId": uid, "caller": f"{who}@corp.com", "callerIpAddress": ip,
            "resourceId": f"/subscriptions/{_SUB}/resourceGroups/prod/{rid}", "properties": props or {}}


def m365(ts: datetime, uid: str, workload: str, op: str, who: str, ip: str, **extra: Any) -> dict:
    return {"Id": uid, "CreationTime": to_iso(ts)[:19], "Operation": op, "Workload": workload, "UserId": f"{who}@corp.com",
            "ClientIP": ip, "ResultStatus": "Succeeded", "OrganizationId": _SUB, "RecordType": 1, **extra}


def oci(ts: datetime, uid: str, service: str, name: str, who: str, ip: str) -> dict:
    return {"eventId": uid, "eventTime": _z(ts), "eventType": f"com.oraclecloud.{service}.{name}", "source": service, "data": {
        "eventName": name, "compartmentId": TENANCY, "identity": {"principalName": who, "principalId": f"ocid1.user.oc1..{who}",
                                                                  "ipAddress": ip}, "response": {"status": "200"}}}


def alibaba(ts: datetime, uid: str, service: str, name: str, who: str, ip: str, rw: str = "Read", params: dict | None = None) -> dict:
    return {"eventId": uid, "eventTime": _z(ts), "eventName": name, "serviceName": service, "eventSource": f"{service.lower()}.aliyuncs.com",
            "eventRW": rw, "acsRegion": "ap-south-1", "sourceIpAddress": ip, "requestParameters": params or {},
            "userIdentity": {"type": "ram-user", "userName": who, "accountId": "5123", "principalId": f"2{len(who)}77"}}


def ibm(ts: datetime, uid: str, action: str, who: str, ip: str) -> dict:
    return {"id": uid, "eventTime": to_iso(ts), "action": action, "outcome": "success", "severity": "normal",
            "initiator": {"id": f"IBMid-{who}", "name": f"{who}@corp.com", "host": {"address": ip}},
            "target": {"id": "crn:v1:bluemix:public:x", "name": "target"}, "observer": {"name": "ActivityTracker"}}


def github(ts: datetime, uid: str, action: str, who: str, ip: str, **extra: Any) -> dict:
    return {"_document_id": uid, "@timestamp": int(ts.timestamp() * 1000), "action": action, "actor": who, "actor_ip": ip,
            "org": "corp", "repo": "corp/shop", **extra}


def k8s(ts: datetime, uid: str, verb: str, resource: str, who: str, ip: str) -> dict:
    return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": uid, "stage": "ResponseComplete", "verb": verb,
            "requestURI": f"/api/v1/{resource}", "user": {"username": who, "groups": ["system:authenticated"]}, "sourceIPs": [ip],
            "objectRef": {"resource": resource, "namespace": "shop"}, "responseStatus": {"code": 200},
            "requestReceivedTimestamp": to_iso(ts), "stageTimestamp": to_iso(ts)}


def vpcflow(ts: datetime, src: str, sport: int, dst: str, dport: int, ok: bool = True) -> str:
    t = int(ts.timestamp())
    return (f"2 111122223333 eni-0a1b2c3d {src} {dst} {sport} {dport} 6 12 5400 {t} {t + 50} {'ACCEPT' if ok else 'REJECT'} OK")


def baseline(sim: Simulator) -> list[SimRecord]:
    from .generator import SimRecord
    rng = random.Random(f"{sim.seed}/clouds")              # its own: the rest of the simulation stays as it was
    out: list[SimRecord] = []
    n = 0

    def add(ts: datetime, st: str, doc: Any) -> None:
        out.append(SimRecord(ts, st, f"cloud-{st}", doc))

    def uid(kind: str) -> str:
        nonlocal n
        n += 1
        return f"{kind}-{sim.seed}-{n}"
    for day in range(sim.days + 1):
        d0 = sim.start + timedelta(days=day)

        def at(a: float, b: float, d0: datetime = d0) -> datetime:
            return d0 + timedelta(seconds=int(rng.uniform(a, b) * 3600))
        for u in sim.users:
            t = at(8, 10)
            if rng.random() < 0.15:
                add(t - timedelta(seconds=40), "okta", okta(t - timedelta(seconds=40), uid("ok"), "user.session.start", u.name,
                                                             u.country_ip, "FAILURE"))
            add(t, "okta", okta(t, uid("ok"), "user.session.start", u.name, u.country_ip))
            for _ in range(int(3 * sim.scale)):
                t = at(9, 18)
                op, wl = rng.choice([("FileAccessed", "SharePoint"), ("FileDownloaded", "OneDrive"), ("MailItemsAccessed", "Exchange"),
                                     ("FileModified", "SharePoint"), ("MessageSent", "MicrosoftTeams")])
                add(t, "m365", m365(t, uid("m3"), wl, op, u.name, u.country_ip, ObjectId="https://corp.sharepoint.com/sites/a/plan.docx"))
        for _ in range(int(20 * sim.scale)):
            t = at(0, 24)
            add(t, "gcp_audit", gcp(t, uid("gc"), *rng.choice([
                ("compute.googleapis.com", "v1.compute.instances.list"), ("storage.googleapis.com", "storage.objects.get"),
                ("container.googleapis.com", "google.container.v1.ClusterManager.ListClusters"),
                ("run.googleapis.com", "google.cloud.run.v1.Services.ReplaceService")]), "deploy@corp-prod.iam.gserviceaccount.com",
                "198.51.100.150"))
            t = at(0, 24)
            add(t, "k8s_audit", k8s(t, uid("k8"), rng.choice(["get", "list", "watch"]), rng.choice(["pods", "services", "configmaps"]),
                                    "system:serviceaccount:shop:web", "10.8.0.4"))
            t = at(0, 24)
            add(t, "aws_vpcflow", vpcflow(t, "10.8.1.7", rng.randint(33000, 60000), "10.8.2.9", 5432))
        for _ in range(int(6 * sim.scale)):
            t = at(9, 18)
            add(t, "azure_activity", azure(t, uid("az"), rng.choice([
                "MICROSOFT.COMPUTE/VIRTUALMACHINES/START/ACTION", "MICROSOFT.WEB/SITES/WRITE",
                "MICROSOFT.RESOURCES/DEPLOYMENTS/WRITE"]), rng.choice(["alice", "trent"]), OFFICE))
            t = at(9, 18)
            add(t, "oci", oci(t, uid("oc"), "ComputeApi", rng.choice(["ListInstances", "GetInstance", "ListVcns"]), "trent", OFFICE))
            t = at(9, 18)
            add(t, "alibaba", alibaba(t, uid("al"), "Ecs", rng.choice(["DescribeInstances", "DescribeDisks"]), "trent", OFFICE))
            t = at(9, 18)
            add(t, "ibm", ibm(t, uid("ib"), rng.choice(["containers-kubernetes.cluster.read", "cloud-object-storage.object.read"]),
                              "trent", OFFICE))
            t = at(9, 18)
            add(t, "github", github(t, uid("gh"), rng.choice(["git.push", "pull_request.merge", "workflows.completed_workflow_run"]),
                                    rng.choice(["bob", "erin", "frank"]), "198.51.100.40"))
        t = at(11, 15)                                      # one ordinary administration task a day
        add(t, *[("okta", okta(t, uid("ok"), "group.user_membership.add", "alice", OFFICE, target=[{"type": "User", "alternateId": "bob@corp.com"}])),
                 ("azure_activity", azure(t, uid("az"), "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE", "alice", OFFICE,
                                          props={"sourceAddressPrefix": "192.0.2.0/24"})),
                 ("gcp_audit", gcp(t, uid("gc"), "compute.googleapis.com", "v1.compute.snapshots.insert", "alice@corp.com", OFFICE)),
                 ("github", github(t, uid("gh"), "org.add_member", "alice", OFFICE, user="new-colleague"))][day % 4])
    return out


def attack(sim: Simulator, t0: datetime) -> list[SimRecord]:
    """A phished developer account: the second factor is removed, then keys, full rights and blinded monitoring at every
    vendor, mail hidden from the owner, disks shared and logs deleted, all from one address."""
    from .generator import SimRecord
    m = lambda n: t0 + timedelta(minutes=n)  # noqa: E731
    who, ip, x = VICTIM, ATTACKER, f"mc-{sim.seed}"
    user = sim._iam_user(who)
    steps: list[tuple[int, str, Any, list[str]]] = [
        (0, "okta", okta(m(0), f"{x}-0", "user.session.start", who, ip), ["T1078.004"]),
        (2, "okta", okta(m(2), f"{x}-1", "user.mfa.factor.deactivate", who, ip), ["T1556.006"]),
        (5, "gcp_audit", gcp(m(5), f"{x}-2", "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey", f"{who}@corp.com", ip,
                             kind="service_account"), ["T1098.001"]),
        (7, "gcp_audit", gcp(m(7), f"{x}-3", "cloudresourcemanager.googleapis.com", "SetIamPolicy", f"{who}@corp.com", ip, {
            "policy": {"bindings": [{"role": "roles/owner", "members": ["user:helper@example.net"]}]}}), ["T1098.003"]),
        (9, "gcp_audit", gcp(m(9), f"{x}-4", "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink", f"{who}@corp.com",
                             ip), ["T1685.002"]),
        (12, "aws_cloudtrail", sim._cloudtrail(m(12), "CreateUser", "iam.amazonaws.com", user, ip, params={"userName": "support-sync"}),
         ["T1136.003"]),
        (13, "aws_cloudtrail", sim._cloudtrail(m(13), "AttachUserPolicy", "iam.amazonaws.com", user, ip, params={
            "userName": "support-sync", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}), ["T1098.003"]),
        (15, "aws_cloudtrail", sim._cloudtrail(m(15), "DeleteDetector", "guardduty.amazonaws.com", user, ip,
                                               params={"detectorId": "ab12"}), ["T1685"]),
        (18, "azure_activity", azure(m(18), f"{x}-5", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE", who, ip), ["T1685.002"]),
        (20, "azure_activity", azure(m(20), f"{x}-6", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE", who, ip,
                                     props={"sourceAddressPrefix": "0.0.0.0/0"}), ["T1686.001"]),
        (23, "m365", m365(m(23), f"{x}-7", "Exchange", "New-InboxRule", who, ip, Parameters=[
            {"Name": "SubjectContainsWords", "Value": "security alert;invoice"}, {"Name": "DeleteMessage", "Value": "True"}]),
         ["T1564.008"]),
        (26, "alibaba", alibaba(m(26), f"{x}-8", "Actiontrail", "StopLogging", who, ip, "Write"), ["T1685.002"]),
        (28, "oci", oci(m(28), f"{x}-9", "IdentityControlPlane", "UploadApiKey", who, ip), ["T1098.001"]),
        (31, "ibm", ibm(m(31), f"{x}-10", "iam-identity.serviceid-apikey.create", who, ip), ["T1098.001"]),
        (34, "github", github(m(34), f"{x}-11", "protected_branch.destroy", who, ip), ["T1195.002"]),
    ]
    return [SimRecord(m(n), st, f"cloud-{st}", doc, sim._lab("multi-cloud", tech)) for n, st, doc, tech in steps]
