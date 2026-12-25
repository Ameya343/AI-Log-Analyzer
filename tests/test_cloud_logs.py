"""Logs of the cloud services themselves, in the formats the vendors document: what ALA reads out of each record, that the
automatic source type recognises it, and that the same action has the same name at every vendor."""
from __future__ import annotations

import json
import random
from pathlib import Path

import pytest
from cloud_samples import DEVICES, FRONT, FRONT_ROW, SAMPLES

import ala
from ala.cloud.actions import ACTIONS, _table, action_key, name_for, tag_cloud_action
from ala.detect.sigma.engine import SigmaEngine
from ala.detect.sigma.rule import load_rules
from ala.ingest import gate
from ala.parsers import Normalizer, create_parser
from ala.parsers.base import RawRecord
from ala.parsers.cloud_auto import guess_type
from ala.schema.event import get

def admitted(*records: tuple[str, object]) -> list[RawRecord]:
    """The records that pass the logs-only gate, as in the real pipeline."""
    out = []
    for source_type, payload in records:
        try:
            out.append(gate.admit(RawRecord("t", "s", source_type, payload)))
        except gate.NotALog:
            pass
    return out


def events_of(source_type: str, payload: object) -> list[dict]:
    res = Normalizer().normalize(admitted((source_type, payload)))
    assert not res.failures, [f for f in res.failures]
    return res.events


def expect(ev: dict, wanted: dict[str, object]) -> None:
    for path, value in wanted.items():
        found = get(ev, path)
        if path == "@timestamp":
            assert str(ev["@timestamp"]).startswith(str(value)), ev["@timestamp"]
        elif isinstance(value, list) and isinstance(found, list):
            assert set(value) <= set(found), (path, found)
        elif isinstance(found, list) and not isinstance(value, list):
            assert value in found, (path, found)
        else:
            assert found == value, (path, found)


@pytest.mark.parametrize("name", [*SAMPLES, *DEVICES])
def test_a_documented_record_is_understood(name):
    source_type, payload, wanted, _ = {**SAMPLES, **DEVICES}[name]
    evs = events_of(source_type, payload)
    expect(evs[0], wanted)
    text = payload if isinstance(payload, str) else json.dumps(payload)              # the same record as a line of text
    expect(events_of(source_type, text)[0], wanted)


@pytest.mark.parametrize("name", [n for n, s in SAMPLES.items() if s[3]])
def test_the_record_is_recognised_without_a_source_type(name):
    source_type, payload, wanted, _ = SAMPLES[name]
    named, auto = events_of(source_type, payload), events_of("cloud", payload)
    expect(auto[0], wanted)
    assert len(named) == len(auto)
    assert [e["event"]["id"] for e in named] == [e["event"]["id"] for e in auto], "the same log by two routes must be one event"


def test_a_mixed_feed_keeps_every_record():
    """Everything of one organisation through one topic or one bucket, in any order."""
    rng = random.Random(7)
    chosen = [n for n, s in SAMPLES.items() if s[3]]
    want = {n: len(events_of(SAMPLES[n][0], SAMPLES[n][1])) for n in chosen}
    for _ in range(20):
        rng.shuffle(chosen)
        res = Normalizer().normalize(admitted(*(("cloud", SAMPLES[n][1]) for n in chosen)))
        assert not res.failures
        assert len(res.events) == sum(want.values())


def test_column_headers_apply_to_the_lines_that_follow():
    lines = (FRONT + FRONT_ROW).splitlines() + [FRONT_ROW.replace("192.0.2.100", "192.0.2.101")]
    for st in ("aws_cloudfront", "cloud"):
        res = Normalizer().normalize(admitted(*((st, x) for x in lines)))
        assert not res.failures and res.skipped == 2 and [e["source"]["ip"] for e in res.events] == ["192.0.2.100", "192.0.2.101"]
        assert res.events[0]["user_agent"]["original"] == "Mozilla/5.0 (X11)" and res.events[0]["http"]["response"]["status_code"] == 200


@pytest.mark.parametrize("payload", [{}, {"a": 1}, [], "", "hello", {"Records": []}, {"records": [None]}, {"eventName": 5}, {"message": {"data": "@@"}},
                                     {"logName": 1, "insertId": 2}, {"category": ["x"], "resourceId": {}}, {"detail-type": 1, "detail": {}}])
def test_other_things_are_refused_and_never_guessed(payload):
    res = Normalizer().normalize(admitted(("cloud", payload)))
    assert not res.events and not [why for _, why in res.failures if "parser error" in why]


def _damage(rng: random.Random, value: object) -> object:
    """One value somewhere in the record becomes something else: another type, very long, or gone."""
    odd = [None, 0, -1, True, "", "x" * 5000, [], {}, [None], {"a": {"b": 1}}, 1e308, "\x00\u202e", "9" * 400]
    if isinstance(value, dict) and value and rng.random() < 0.85:
        k = rng.choice(list(value))
        return {**value, k: _damage(rng, value[k])}
    if isinstance(value, list) and value and rng.random() < 0.7:
        i = rng.randrange(len(value))
        return value[:i] + [_damage(rng, value[i])] + value[i + 1:]
    return rng.choice(odd)


@pytest.mark.parametrize("name", SAMPLES)
@pytest.mark.parametrize("seed", range(12))
def test_damaged_records_never_break_the_pipeline(name, seed):
    source_type, payload, *_ = SAMPLES[name]
    rng = random.Random(f"{name}{seed}")
    good = events_of(source_type, payload)
    for _ in range(12):
        if isinstance(payload, str):
            i = rng.randrange(len(payload))
            bad: object = payload[:i] + rng.choice(["", '"', "\x00", " ", "-", "\\"]) + payload[i + rng.randrange(6):]
        else:
            bad = _damage(rng, json.loads(json.dumps(payload)))
        res = Normalizer().normalize(admitted((source_type, bad), ("cloud", bad), (source_type, payload)))
        assert not [why for _, why in res.failures if "parser error" in why], (bad, res.failures)
        assert res.events[-len(good):] and res.events[-1]["event"]["id"] == good[-1]["event"]["id"], "the good record next to it was lost"
        json.dumps(res.events, allow_nan=False)


# ------------------------------------------------------------------------ one name for one action
# product, provider as the parser writes it, the vendor's own name of the action
REAL: dict[str, list[tuple[str, str, str]]] = {
    "user.create": [("aws", "iam.amazonaws.com", "CreateUser"), ("azure", "", "Add user"), ("azure", "", "Invite external user"),
                    ("gcp", "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccount"), ("gcp", "admin.googleapis.com", "CREATE_USER"),
                    ("oci", "IdentityControlPlane", "CreateUser"), ("alibaba", "Ram", "CreateUser"), ("okta", "okta", "user.lifecycle.create"),
                    ("github", "github", "org.add_member"), ("m365", "AzureActiveDirectory", "Add user.")],
    "user.delete": [("aws", "iam.amazonaws.com", "DeleteUser"), ("azure", "", "Delete user"), ("oci", "IdentityControlPlane", "DeleteUser"),
                    ("gcp", "iam.googleapis.com", "google.iam.admin.v1.DeleteServiceAccount"), ("okta", "okta", "user.lifecycle.deactivate")],
    "key.create": [("aws", "iam.amazonaws.com", "CreateAccessKey"), ("azure", "", "Add service principal credentials"),
                   ("azure", "", "Update application \u2013 Certificates and secrets management "),
                   ("gcp", "iam.googleapis.com", "google.iam.admin.v1.CreateServiceAccountKey"), ("oci", "IdentityControlPlane", "CreateApiKey"),
                   ("oci", "IdentityControlPlane", "UploadApiKey"), ("alibaba", "Ram", "CreateAccessKey"),
                   ("ibm", "iam-identity", "iam-identity.serviceid-apikey.create"), ("okta", "okta", "system.api_token.create"),
                   ("github", "github", "personal_access_token.access_granted")],
    "key.reuse_or_reset": [("aws", "iam.amazonaws.com", "CreateLoginProfile"), ("azure", "", "Reset password (by admin)"),
                           ("okta", "okta", "user.account.reset_password"), ("gcp", "admin.googleapis.com", "CHANGE_PASSWORD")],
    "role.grant": [("aws", "iam.amazonaws.com", "AttachUserPolicy"), ("aws", "iam.amazonaws.com", "PutRolePolicy"),
                   ("azure", "", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE"), ("azure", "", "Add member to role"),
                   ("azure", "", "Add eligible member to role in PIM completed (permanent)"),
                   ("gcp", "cloudresourcemanager.googleapis.com", "SetIamPolicy"), ("gcp", "iam.googleapis.com", "google.iam.admin.v1.SetIamPolicy"),
                   ("gcp", "admin.googleapis.com", "ASSIGN_ROLE"), ("kubernetes", "kubernetes", "create:clusterrolebindings"),
                   ("oci", "IdentityControlPlane", "AddUserToGroup"), ("alibaba", "Ram", "AttachPolicyToUser"),
                   ("ibm", "iam-am", "iam-am.policy.create"), ("okta", "okta", "user.account.privilege.grant"), ("github", "github", "org.update_member")],
    "role.create": [("aws", "iam.amazonaws.com", "CreateRole"), ("kubernetes", "kubernetes", "create:clusterroles"), ("alibaba", "Ram", "CreateRole")],
    "role.assume": [("aws", "sts.amazonaws.com", "AssumeRole"), ("aws", "sts.amazonaws.com", "AssumeRoleWithSAML"), ("alibaba", "Sts", "AssumeRole"),
                    ("gcp", "iamcredentials.googleapis.com", "GenerateAccessToken"), ("azure", "", "MICROSOFT.AUTHORIZATION/ELEVATEACCESS/ACTION")],
    "mfa.disable": [("aws", "iam.amazonaws.com", "DeactivateMFADevice"), ("azure", "", "Disable Strong Authentication"),
                    ("azure", "", "User deleted security info"), ("okta", "okta", "user.mfa.factor.deactivate"),
                    ("alibaba", "Ram", "UnbindMFADevice"), ("oci", "IdentityControlPlane", "DeleteMfaTotpDevice"),
                    ("gcp", "login.googleapis.com", "2sv_disable"), ("github", "github", "org.disable_two_factor_requirement")],
    "mfa.register": [("aws", "iam.amazonaws.com", "EnableMFADevice"), ("azure", "", "User registered security info")],
    "access_policy.change": [("azure", "", "Update conditional access policy"), ("okta", "okta", "policy.lifecycle.deactivate"),
                             ("aws", "iam.amazonaws.com", "UpdateAccountPasswordPolicy")],
    "federation.change": [("aws", "iam.amazonaws.com", "UpdateSAMLProvider"), ("azure", "", "Set federation settings on domain"),
                          ("okta", "okta", "system.idp.lifecycle.create"), ("oci", "IdentityControlPlane", "CreateIdentityProvider")],
    "app.consent": [("azure", "", "Consent to application"), ("azure", "", "Add delegated permission grant"), ("gcp", "token.googleapis.com", "authorize")],
    "logging.disable": [("aws", "cloudtrail.amazonaws.com", "StopLogging"), ("aws", "cloudtrail.amazonaws.com", "DeleteTrail"),
                        ("aws", "ec2.amazonaws.com", "DeleteFlowLogs"), ("aws", "logs.amazonaws.com", "DeleteLogGroup"),
                        ("azure", "", "MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE"),
                        ("gcp", "logging.googleapis.com", "google.logging.v2.ConfigServiceV2.DeleteSink"), ("alibaba", "Actiontrail", "StopLogging"),
                        ("oci", "LoggingControlPlane", "DeleteLogGroup"), ("ibm", "atracker", "atracker.target.delete"),
                        ("m365", "Exchange", "Set-AdminAuditLogConfig"), ("okta", "okta", "system.log_stream.lifecycle.deactivate"),
                        ("github", "github", "audit_log_streaming.destroy")],
    "detection.disable": [("aws", "guardduty.amazonaws.com", "DeleteDetector"), ("aws", "securityhub.amazonaws.com", "DisableSecurityHub"),
                          ("aws", "config.amazonaws.com", "DeleteConfigRule"), ("azure", "", "MICROSOFT.SECURITY/PRICINGS/WRITE"),
                          ("azure", "", "MICROSOFT.NETWORK/AZUREFIREWALLS/DELETE"), ("alibaba", "Sas", "ModifyPushAllTask"),
                          ("gcp", "securitycenter.googleapis.com", "google.cloud.securitycenter.v2.SecurityCenter.CreateMuteConfig"),
                          ("oci", "CloudGuard", "DeleteTarget"), ("m365", "Exchange", "Disable-SafeLinksRule")],
    "firewall.change": [("aws", "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"), ("azure", "", "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE"),
                        ("gcp", "compute.googleapis.com", "v1.compute.firewalls.insert"), ("gcp", "compute.googleapis.com", "beta.compute.firewalls.patch"),
                        ("alibaba", "Ecs", "AuthorizeSecurityGroup"), ("oci", "VirtualNetwork", "UpdateSecurityList"),
                        ("ibm", "is", "is.security-group.security-group_rule.create")],
    "storage.policy": [("aws", "s3.amazonaws.com", "PutBucketPolicy"), ("aws", "s3.amazonaws.com", "PutBucketAcl"),
                       ("gcp", "storage.googleapis.com", "storage.setIamPermissions"), ("azure", "", "MICROSOFT.STORAGE/STORAGEACCOUNTS/WRITE"),
                       ("alibaba", "Oss", "PutBucketAcl"), ("oci", "ObjectStorage", "CreatePreauthenticatedRequest")],
    "storage.delete": [("aws", "s3.amazonaws.com", "DeleteBucket"), ("aws", "rds.amazonaws.com", "DeleteDBInstance"),
                       ("gcp", "storage.googleapis.com", "storage.buckets.delete"), ("azure", "", "MICROSOFT.STORAGE/STORAGEACCOUNTS/DELETE"),
                       ("alibaba", "Oss", "DeleteBucket"), ("oci", "ObjectStorage", "DeleteBucket"), ("ibm", "cloud-object-storage",
                       "cloud-object-storage.bucket.delete"), ("github", "github", "repo.destroy")],
    "storage.read": [("aws", "s3.amazonaws.com", "GetObject"), ("aws", "s3.amazonaws.com", "REST.GET.OBJECT"), ("azure", "storage", "GetBlob"),
                     ("gcp", "storage.googleapis.com", "storage.objects.get"), ("alibaba", "Oss", "GetObject"), ("oci", "ObjectStorage", "GetObject")],
    "backup.delete": [("aws", "backup.amazonaws.com", "DeleteRecoveryPoint"), ("azure", "", "MICROSOFT.RECOVERYSERVICES/VAULTS/DELETE"),
                      ("oci", "BlockStorage", "DeleteVolumeBackup")],
    "secret.read": [("aws", "secretsmanager.amazonaws.com", "GetSecretValue"), ("azure", "keyvault", "SecretGet"),
                    ("gcp", "secretmanager.googleapis.com", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion"),
                    ("oci", "SecretsService", "GetSecretBundle"), ("alibaba", "Kms", "GetSecretValue"), ("kubernetes", "kubernetes", "list:secrets"),
                    ("ibm", "secrets-manager", "secrets-manager.secret.read")],
    "encryption_key.delete": [("aws", "kms.amazonaws.com", "ScheduleKeyDeletion"), ("azure", "keyvault", "KeyDelete"), ("alibaba", "Kms", "DisableKey"),
                              ("gcp", "cloudkms.googleapis.com", "DestroyCryptoKeyVersion")],
    "vm.create": [("aws", "ec2.amazonaws.com", "RunInstances"), ("azure", "", "MICROSOFT.COMPUTE/VIRTUALMACHINES/WRITE"),
                  ("gcp", "compute.googleapis.com", "v1.compute.instances.insert"), ("oci", "ComputeApi", "LaunchInstance"), ("alibaba", "Ecs", "RunInstances"),
                  ("ibm", "is", "is.instance.instance.create")],
    "vm.delete": [("aws", "ec2.amazonaws.com", "TerminateInstances"), ("azure", "", "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE"),
                  ("gcp", "compute.googleapis.com", "v1.compute.instances.delete"), ("oci", "ComputeApi", "TerminateInstance")],
    "snapshot.create": [("aws", "ec2.amazonaws.com", "CreateSnapshot"), ("azure", "", "MICROSOFT.COMPUTE/SNAPSHOTS/WRITE"),
                        ("gcp", "compute.googleapis.com", "v1.compute.disks.createSnapshot")],
    "snapshot.share": [("aws", "ec2.amazonaws.com", "ModifySnapshotAttribute"), ("alibaba", "Ecs", "ModifyImageSharePermission")],
    "vm.command": [("aws", "ssm.amazonaws.com", "SendCommand"), ("azure", "", "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION"),
                   ("alibaba", "Ecs", "RunCommand"), ("oci", "x", "CreateInstanceAgentCommand")],
    "function.create": [("aws", "lambda.amazonaws.com", "CreateFunction20150331"), ("aws", "lambda.amazonaws.com", "UpdateFunctionCode20150331v2"),
                        ("azure", "", "MICROSOFT.WEB/SITES/FUNCTIONS/WRITE"),
                        ("gcp", "cloudfunctions.googleapis.com", "google.cloud.functions.v2.FunctionService.CreateFunction")],
    "container.deploy": [("aws", "ecs.amazonaws.com", "RunTask"), ("kubernetes", "kubernetes", "create:daemonsets"), ("gcp", "k8s.io", "io.k8s.core.v1.pods.create")],
    "container.exec": [("aws", "ecs.amazonaws.com", "ExecuteCommand"), ("kubernetes", "kubernetes", "create:pods/exec"), ("gcp", "k8s.io", "io.k8s.core.v1.pods.exec.create")],
    "org.change": [("aws", "organizations.amazonaws.com", "LeaveOrganization"), ("gcp", "cloudresourcemanager.googleapis.com", "CreateProject")],
    "mail.rule": [("m365", "Exchange", "New-InboxRule"), ("m365", "Exchange", "Set-InboxRule"), ("m365", "Exchange", "UpdateInboxRules")],
    "mail.forward": [("m365", "Exchange", "Set-Mailbox")], "mail.delegate": [("m365", "Exchange", "Add-MailboxPermission")],
    "mail.read": [("m365", "Exchange", "MailItemsAccessed")], "mail.delete": [("m365", "Exchange", "HardDelete")],
    "file.share": [("m365", "SharePoint", "AnonymousLinkCreated"), ("gcp", "drive.googleapis.com", "change_user_access")],
    "file.download": [("m365", "OneDrive", "FileDownloaded"), ("github", "github", "git.clone")],
    "directory.read": [("aws", "iam.amazonaws.com", "ListUsers"), ("aws", "sts.amazonaws.com", "GetCallerIdentity"), ("alibaba", "Ram", "ListUsers")],
    "resource.read": [("aws", "ec2.amazonaws.com", "DescribeInstances"), ("gcp", "compute.googleapis.com", "v1.compute.instances.list")],
    "ai.invoke": [("aws", "bedrock.amazonaws.com", "InvokeModel"), ("gcp", "aiplatform.googleapis.com",
                  "google.cloud.aiplatform.v1.PredictionService.GenerateContent")],
}
CASES = [(name, *row) for name, rows in REAL.items() for row in rows]


@pytest.mark.parametrize("name,product,provider,action", CASES, ids=[f"{n}-{p}-{a}"[:80] for n, p, _, a in CASES])
def test_the_vendors_name_of_an_action_gets_the_shared_name(name, product, provider, action):
    assert name_for(product, provider, action) == name
    key = action_key(product, provider, action)
    also = [n for n, rx in _table(product) if rx.match(key)]
    assert also == [name], "two shared names claim the same action"


@pytest.mark.parametrize("product,provider,action", [
    ("aws", "iam.amazonaws.com", "GetUser"), ("aws", "s3.amazonaws.com", "HeadBucket"), ("aws", "evil.amazonaws.com", "CreateUser"),
    ("aws", "iam.amazonaws.com", "CreateUserX"), ("azure", "", "Update user"), ("azure", "", "MICROSOFT.COMPUTE/VIRTUALMACHINES/READ"),
    ("gcp", "compute.googleapis.com", "v1.compute.instances.get"), ("alibaba", "Ecs", "TagResources"), ("oci", "ComputeApi", "GetInstance"),
    ("ibm", "is", "is.instance.instance.read"), ("okta", "okta", "user.session.start"), ("m365", "SharePoint", "PageViewed"),
    ("github", "github", "repo.create"), ("kubernetes", "kubernetes", "get:pods"), ("aws", "", ""), ("nothing", "x", "CreateUser")])
def test_everyday_actions_get_no_shared_name(product, provider, action):
    assert not action or product == "nothing" or name_for(product, provider, action) is None


@pytest.fixture(scope="module")
def engine() -> SigmaEngine:
    from ala.mitre.attack import default_db
    rules, correlations = load_rules([Path(ala.__file__).parent / "rules"], default_db())[:2]
    return SigmaEngine(rules, correlations)


SEARCH_ONLY = {"role.assume", "storage.read", "mail.delete"}        # everyday actions: found by a search, no alert of their own


def test_rules_and_shared_names_fit_together(engine):
    """No rule waits for an action that no log can carry, and every action a rule should see has one."""
    used = {str(c.expected[i]) for r in engine.rules for s in r.selections.values() for alt in s.alternatives for c in alt
            if c.field == "ala.cloud_action" for i in range(len(c.expected))}
    assert len(used) > 40 and not used - set(ACTIONS), sorted(used - set(ACTIONS))
    assert set(ACTIONS) - used <= SEARCH_ONLY


@pytest.mark.parametrize("category", [None, "cloud_audit", "http"])
def test_the_rule_fires_for_every_vendor_and_every_kind_of_record(engine, category):
    """Also for a service's own log, which has no category or another one: a secret read in a key vault is a secret read."""
    for name, product, provider, action in CASES:
        ev = {"ala": {"product": product, "service": "x", "native": {}, "tenant": "t"}, "user": {"name": "eva"},
              "event": {"action": action, "provider": provider, "outcome": "success"}, "source": {"ip": "203.0.113.7"}}
        if category:
            ev["ala"]["category"] = category
        tag_cloud_action(ev)
        found = [r for r in engine.match(ev) if r.logsource.get("category") == "cloud_audit"]
        special = {"role.create", "storage.policy", "firewall.change", "file.share", "mail.rule", "mail.forward", "mail.delegate", "mail.read", "file.download"}
        assert found or name in SEARCH_ONLY | special, (name, product, action)


@pytest.mark.parametrize("sample,rule", [
    ("key vault", "ala-cloud-secret-read"), ("storage anonymous", "ala-cloud-anonymous-read"), ("s3 anonymous read", "ala-cloud-anonymous-read"),
    ("aks audit", "ala-cloud-container-exec"), ("oracle audit", "ala-cloud-user-created"), ("alibaba key", "ala-cloud-key-created"),
    ("ibm key", "ala-cloud-key-created"), ("ibm exported line", "ala-cloud-key-created"), ("github", "ala-cloud-mfa-disabled"),
    ("bitbucket", "ala-cloud-storage-deleted"), ("workspace in cloud logging", "ala-cloud-role-granted"), ("exchange inbox rule", "ala-m365-hiding-rule"),
    ("okta failed login", "ala-cloud-login-failed"), ("microsoft 365 failed sign-in", "ala-cloud-login-failed"),
    ("workspace failed login", "ala-cloud-login-failed"), ("alibaba root login", "ala-cloud-console-login"), ("entra risk", "ala-idp-token-risk")])
def test_a_documented_record_reaches_the_rule_written_for_it(engine, sample, rule):
    ev = events_of(*SAMPLES[sample][:2])[0]
    assert rule in {r.id for r in engine.match(ev)}


def test_an_anonymous_read_in_cloudtrail():
    ev = events_of("aws_cloudtrail", {"eventVersion": "1.08", "userIdentity": {"type": "AWSAccount", "principalId": "", "accountId":
        "ANONYMOUS_PRINCIPAL"}, "eventTime": "2026-12-24T12:00:00Z", "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
        "awsRegion": "eu-west-1", "sourceIPAddress": "203.0.113.7", "eventID": "e-9", "requestParameters": {"bucketName": "b", "key": "k"}})[0]
    assert get(ev, "ala.anonymous") is True and get(ev, "ala.cloud_action") == "storage.read"


@pytest.mark.parametrize("product,provider,action,native,public,admin", [
    ("aws", "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", {"requestParameters": {"ipPermissions": {"items": [
        {"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}}, True, None),
    ("aws", "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", {"requestParameters": {"ipPermissions": {"items": [
        {"ipRanges": {"items": [{"cidrIp": "10.0.0.0/8"}]}}]}}}, None, None),
    ("aws", "iam.amazonaws.com", "AttachUserPolicy", {"requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}, None, True),
    ("aws", "iam.amazonaws.com", "AttachUserPolicy", {"requestParameters": {"policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}, None, None),
    ("aws", "iam.amazonaws.com", "PutUserPolicy", {"requestParameters": {"policyDocument": '{"Effect":"Allow","Action":"*","Resource":"*"}'}}, None, True),
    ("aws", "s3.amazonaws.com", "PutBucketPolicy", {"requestParameters": {"bucketPolicy": {"Statement": [{"Principal": "*"}]}}}, True, None),
    ("gcp", "cloudresourcemanager.googleapis.com", "SetIamPolicy", {"protoPayload": {"serviceData": {"policyDelta": {"bindingDeltas": [
        {"action": "ADD", "role": "roles/owner", "member": "user:x@y"}]}}}}, None, True),
    ("gcp", "storage.googleapis.com", "storage.setIamPermissions", {"member": "allUsers"}, True, None),
    ("alibaba", "Ram", "AttachPolicyToUser", {"requestParameters": {"PolicyName": "AdministratorAccess"}}, None, True),
    ("azure", "", "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", {"properties": {"requestbody":
        '{"Properties":{"RoleDefinitionId":"/x/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"}}'}}, None, True),
    ("kubernetes", "kubernetes", "create:clusterrolebindings", {"requestObject": {"roleRef": {"name": "cluster-admin"}}}, None, True),
    ("aws", "ec2.amazonaws.com", "DescribeInstances", {"x": "0.0.0.0/0 AdministratorAccess"}, None, None)])
def test_opened_to_everyone_and_full_rights_are_marked(product, provider, action, native, public, admin):
    ev = {"ala": {"product": product, "native": native}, "event": {"action": action, "provider": provider}}
    tag_cloud_action(ev)
    assert get(ev, "ala.cloud_public") is public and get(ev, "ala.cloud_admin") is admin


def test_patterns_answer_quickly_on_hostile_names():
    import time
    t0 = time.perf_counter()
    for product in ("aws", "azure", "gcp", "oci", "alibaba", "ibm", "okta", "github", "m365", "kubernetes"):
        for text in ("a" * 300, "." * 300, "a." * 150, "iam-identity." * 23, "MICROSOFT.NETWORK/" * 16, "-" * 300):
            name_for(product, text[:200], text)
    assert time.perf_counter() - t0 < 2.0


def test_what_the_recogniser_calls_a_record_exists_as_a_parser():
    for name, (_, payload, _, auto) in SAMPLES.items():
        if auto:
            kind = guess_type(payload)
            assert name == "ibm exported line" or kind and create_parser(kind), name      # that one is unpacked first
