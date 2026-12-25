"""The cloud connections in the integration catalogue: fields, set-up steps and the least rights that are enough."""
from __future__ import annotations

import json
from typing import Any

from ..util.forms import FieldSpec as F
from ..util.forms import KindSpec

_LOOKBACK = F("initial_lookback_s", "First read looks back (seconds)", "int", default=3600, help="At most 30 days (2592000).")

AWS_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "ReadLogs", "Effect": "Allow", "Action": [
        "cloudtrail:LookupEvents", "guardduty:ListDetectors", "guardduty:ListFindings", "guardduty:GetFindings",
        "securityhub:GetFindings"], "Resource": "*"},
    {"Sid": "ReadLogGroups", "Effect": "Allow", "Action": "logs:FilterLogEvents",
     "Resource": "arn:aws:logs:*:ACCOUNT-ID:log-group:LOG-GROUP-NAME:*"},
    {"Sid": "ReadLogBucket", "Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject"],
     "Resource": ["arn:aws:s3:::LOG-BUCKET", "arn:aws:s3:::LOG-BUCKET/*"]}]}

CLOUD_KINDS = (
    KindSpec("in.aws", "cloud", "Amazon Web Services", "CloudTrail, GuardDuty, Security Hub, CloudWatch log groups and log "
             "buckets (VPC flow, load balancer, CloudFront, WAF, DNS, S3 access).",
             (F("regions", "Regions", required=True, help="Separated by commas, for example eu-west-1, us-east-1. The region "
                "with IAM and sign-in events is always read too."),
              F("access_key_id", "Access key ID", "secret", True), F("secret_access_key", "Secret access key", "secret", True),
              F("role_arn", "Role to assume", help="Recommended, also for other accounts: arn:aws:iam::123456789012:role/ala-log-reader"),
              F("external_id", "External ID", max_length=1224, help="Only when the role asks for one."),
              F("cloudtrail", "CloudTrail events (who did what)", "bool", default=True),
              F("guardduty", "GuardDuty findings", "bool", default=False),
              F("securityhub", "Security Hub findings", "bool", default=False),
              F("log_groups", "CloudWatch log groups", max_length=8000, multiline=True, help="One per line: name, name@region "
                "or name=source type. The type is recognised when you leave it out."),
              F("s3_locations", "Log buckets", max_length=8000, multiline=True, help="One per line: bucket/prefix, optionally "
                "@region and =source type. Best for large volumes. Reads .gz, JSON and text files."), _LOOKBACK),
             ("Create an IAM user for ALA with no rights of its own except sts:AssumeRole on the role below.",
              "Create a role with the policy below, trusted by that user, with an external ID.",
              "Enter the user's access key and the role here. Leave out the statements for logs that you do not use."),
             json.dumps(AWS_POLICY, indent=2)),
    KindSpec("in.azure", "cloud", "Microsoft Azure, Entra ID and Microsoft 365", "Sign-ins, directory changes, identity risk, "
             "Defender alerts, subscription activity, Exchange / SharePoint / Teams audit and Log Analytics tables.",
             (F("cloud", "Microsoft cloud", "select", True, "public", options=("public", "us_government", "china")),
              F("tenant_id", "Tenant ID", required=True), F("client_id", "Application (client) ID", required=True),
              F("client_secret", "Client secret", "secret", True),
              F("signins", "Entra ID sign-ins", "bool", default=True),
              F("directory_audits", "Entra ID changes (users, roles, apps)", "bool", default=True),
              F("risk", "Entra ID risk detections", "bool", default=False),
              F("defender", "Microsoft Defender alerts", "bool", default=False),
              F("m365", "Microsoft 365 audit log (Exchange, SharePoint, OneDrive, Teams)", "bool", default=False),
              F("subscription_ids", "Subscriptions", max_length=8000, multiline=True, help="Subscription IDs whose activity log is read."),
              F("workspace_id", "Log Analytics workspace ID"),
              F("log_tables", "Log Analytics tables", max_length=2000, help="For example AzureDiagnostics, SecurityEvent, Syslog, "
                "StorageBlobLogs."), _LOOKBACK),
             ("Register an application in Entra ID and add a client secret.",
              "Give it application permissions for the logs you tick (list below) and grant admin consent.",
              "For subscriptions, give it the role Monitoring Reader; for a workspace, Log Analytics Reader."),
             "Microsoft Graph (application): AuditLog.Read.All, IdentityRiskEvent.Read.All, SecurityAlert.Read.All\n"
             "Office 365 Management APIs (application): ActivityFeed.Read, ActivityFeed.ReadDlp\n"
             "Azure roles: Monitoring Reader (subscription), Log Analytics Reader (workspace)"),
    KindSpec("in.gcp", "cloud", "Google Cloud", "Cloud Audit Logs, VPC flow and firewall logs, DNS, load balancers, GKE audit and "
             "Security Command Center.",
             (F("service_account_json", "Service account key (JSON)", "secret", True, multiline=True),
              F("resources", "Resources", max_length=4000, help="projects/my-project, folders/123 or organizations/123, separated by commas."),
              F("audit", "Cloud Audit Logs (who did what, with GKE)", "bool", default=True),
              F("network", "VPC flow, firewall and Cloud IDS logs", "bool", default=False),
              F("dns", "Cloud DNS queries", "bool", default=False), F("web", "Load balancer requests", "bool", default=False),
              F("scc", "Security Command Center findings", "bool", default=False),
              F("organization_id", "Organization ID", help="Only for Security Command Center."), _LOOKBACK),
             ("Create a service account for ALA and a JSON key.", "Give it only the roles below on the project, folder or organization."),
             "roles/logging.viewer\nroles/logging.privateLogViewer   (only for data access logs)\n"
             "roles/securitycenter.findingsViewer   (only for Security Command Center)"),
    KindSpec("in.google_workspace", "cloud", "Google Workspace", "Sign-ins, admin changes, OAuth grants, Drive, Gmail and other "
             "Workspace audit reports.",
             (F("service_account_json", "Service account key (JSON)", "secret", True, multiline=True),
              F("admin_email", "Administrator e-mail", required=True, max_length=254, help="An administrator with the right to read reports."),
              F("applications", "Reports", default="login, admin, token, drive", max_length=400), _LOOKBACK),
             ("Create a service account and a JSON key in Google Cloud, and switch on the Admin SDK API.",
              "In the Admin console, under Security > API controls > Domain-wide delegation, allow its client ID for the scope below."),
             "https://www.googleapis.com/auth/admin.reports.audit.readonly"),
    KindSpec("in.oci", "cloud", "Oracle Cloud Infrastructure", "Audit events and service logs such as VCN flow logs.",
             (F("region", "Region", required=True, help="For example eu-frankfurt-1"),
              F("tenancy_ocid", "Tenancy OCID", required=True), F("user_ocid", "User OCID", required=True),
              F("fingerprint", "Key fingerprint", required=True), F("private_key", "Private key (PEM)", "secret", True, multiline=True),
              F("audit", "Audit events (who did what)", "bool", default=True),
              F("compartment_ocids", "Compartments", max_length=8000, multiline=True, help="Leave empty for the root compartment."),
              F("log_scopes", "Log groups", max_length=8000, multiline=True, help="compartment OCID/log group OCID[/log OCID], one per line."),
              _LOOKBACK),
             ("Create a user and a group for ALA and add an API key to the user.", "Add the policy below for the group."),
             "Allow group ala-log-readers to read audit-events in tenancy\nAllow group ala-log-readers to read log-content in tenancy"),
    KindSpec("in.alibaba", "cloud", "Alibaba Cloud", "ActionTrail events and Security Center alerts.",
             (F("regions", "Regions", required=True, help="For example eu-central-1, ap-southeast-1"),
              F("access_key_id", "AccessKey ID", "secret", True), F("access_key_secret", "AccessKey secret", "secret", True),
              F("actiontrail", "ActionTrail events (who did what)", "bool", default=True),
              F("security_center", "Security Center alerts", "bool", default=False), _LOOKBACK),
             ("Create a RAM user for ALA with programmatic access only.", "Attach a custom policy with the actions below."),
             json.dumps({"Version": "1", "Statement": [{"Effect": "Allow", "Action": [
                 "actiontrail:LookupEvents", "yundun-sas:DescribeSuspEvents"], "Resource": "*"}]}, indent=2)),
    KindSpec("in.ibm", "cloud", "IBM Cloud", "Activity tracking events and other logs in an IBM Cloud Logs instance.",
             (F("region", "Region", required=True, help="For example eu-de"),
              F("instance_id", "Cloud Logs instance ID (GUID)", required=True), F("api_key", "API key", "secret", True),
              F("archive", "Read from the archive bucket (slower, all data)", "bool", default=False), _LOOKBACK),
             ("Route activity tracking events to an IBM Cloud Logs instance.", "Create a service ID with an API key and give it the role below."),
             "Service: IBM Cloud Logs, role: Reader, resource: this instance"),
    KindSpec("in.okta", "cloud", "Okta", "Sign-ins, factors, applications and administrator changes from the system log.",
             (F("url", "Okta address", "url", True, help="https://example.okta.com"), F("token", "API token", "secret", True), _LOOKBACK),
             ("Create an administrator account for ALA with the role Read-only Administrator and make an API token with it.",)),
    KindSpec("in.github", "cloud", "GitHub", "Audit log of an organisation or enterprise (Enterprise Cloud).",
             (F("scope", "Audit log of", "select", True, "organization", options=("organization", "enterprise")),
              F("organization", "Name", required=True, max_length=100), F("token", "Access token", "secret", True),
              F("host", "API host", default="api.github.com", help="api.SUBDOMAIN.ghe.com for data residency."), _LOOKBACK),
             ("Create a token that has only the permission read:audit_log.",)),
)


def build(kind: str, params: dict[str, Any], secrets: dict[str, str], transport: Any = None) -> Any:
    """The connector for a set of form values; raises ``NotALog`` or ``CloudAuthError`` with the reason when it is wrong."""
    from ..config import ConnectorConfig
    from .connectors import CLOUD_CONNECTORS
    cls = CLOUD_CONNECTORS[kind.split(".", 1)[1]]
    p = {**params, **{k: f"check:{k}" for k in secrets}}
    return cls(ConnectorConfig(id="check", type=cls.kind, params=p), None,
               lambda ref: secrets.get(ref.split(":", 1)[1]) if isinstance(ref, str) and ref.startswith("check:") else ref,
               transport)
