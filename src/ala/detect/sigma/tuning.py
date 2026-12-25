"""Community rules whose level is lowered, because one match on its own is ordinary work.

A new firewall rule or one failed sign-in is worth knowing when something else happens, not worth waking somebody. At
level ``low`` such a rule stays in the evidence, counts towards ATT&CK coverage and raises the score of an attack it
belongs to, but does not alert by itself. The dangerous form of the same action has its own rule at a high level: a
firewall opened to the internet, full rights granted, many deletions in a row (``rules/cloud_all_vendors.yml``).
"""
from __future__ import annotations

_ADMIN = """
39c9f26d-6e3b-4dbb-9c7a-4154b0281112 AWS Bucket Deleted
25cb1ba1-8a19-4a23-a198-d252664c8cef AWS EFS Fileshare Modified or Deleted
6a7ba45c-63d8-473e-9736-2eaabff79964 AWS EFS Fileshare Mount Modified or Deleted
92f84194-8d9a-4ee0-8699-c30bfac59780 AWS Key Pair Import Activity
6fb77778-040f-4015-9440-572aa9b6b580 Ingress/Egress Security Group Modification
7a4409fc-f8ca-45f6-8006-127d779eaad9 LoadBalancer Security Group Modification
14f3f1c8-02d5-43a2-a191-91ffb52d3015 RDS Database Security Group Modification
c803b2ce-c4a2-4836-beae-b112010390b1 New Network Route Added
20f754db-d025-4a8f-9d74-e0037e999a9a SES Identity Has Been Deleted
ad87d14e-7599-4633-ba81-aeb60cfe8cd6 Azure Application Gateway Modified or Deleted
835747f1-9329-40b5-9cc3-97d465754ce6 Azure Application Security Group Modified or Deleted
af6925b0-8826-47f1-9324-337507a0babd Azure DNS Zone Modified or Deleted
46530378-f9db-4af9-a9e5-889c177d3881 Azure Device or Configuration Modified or Deleted
512cf937-ea9b-4332-939c-4c2c94baadcd Azure Firewall Modified or Deleted
025c9fe7-db72-49f9-af0d-31341dd7dd57 Azure Firewall Rule Collection Modified or Deleted
2a7d64cf-81fa-4daf-ab1b-ab80b789c067 Azure Firewall Rule Configuration Modified or Deleted
459a2970-bb84-4e6a-a32e-ff0fbd99448d Azure Key Vault Modified or Deleted
80eeab92-0979-4152-942d-96749e11df40 Azure Keyvault Key Modified or Deleted
b831353c-1971-477b-abb6-2828edc3bca1 Azure Keyvault Secrets Modified or Deleted
1c71e254-6655-42c1-b2d6-5e4718d7fc0a Azure Kubernetes CronJob
b02f9591-12c3-4965-986a-88028629b2e1 Azure Kubernetes Pods Deleted
7ee0b4aa-d8d4-4088-b661-20efdf41a04c Azure Kubernetes Secret or Config Object Access
12d027c3-b48c-4d9d-8bb6-a732200034b2 Azure Kubernetes Service Account Modified or Deleted
83c17918-746e-4bd9-920b-8e098bf88c23 Azure Network Firewall Policy Modified or Deleted
d22b4df4-5a67-4859-a578-8c9a0b5af9df Azure Network Security Configuration Modified or Deleted
72af37e2-ec32-47dc-992b-bc288a2708cb Azure New CloudShell Created
d9557b75-267b-4b43-922f-a775e2d1f792 Azure Point-to-site VPN Modified or Deleted
0ddcff6d-d262-40b0-804b-80eb592de8e3 Azure Service Principal Created
448fd1ea-2116-4c62-9cde-a92d120e0f08 Azure Service Principal Removed
61171ffc-d79c-4ae5-8e10-9323dba19cd3 Azure VPN Connection Modified or Deleted
15ef3fac-f0f0-4dc4-ada0-660aa72980b3 Azure Virtual Network Device Modified or Deleted
bcfcc962-0e4a-4fd9-84bb-a833e672df3f Azure Virtual Network Modified or Deleted
d2d901db-7a75-45a1-bc39-0cbf00812192 Number Of Resource Creation Or Deployment Activities
c1182e02-49a3-481c-b3de-0fadc4091488 Rare Subscription-level Operations In Azure
a622fcd2-4b5a-436a-b8a2-a4171161833c Granting Of Permissions To An Account
410d2a41-1e6d-452f-85e5-abdd8257a823 Azure Application Deleted
636e30d5-3736-42ea-96b1-e6e2f8429fd6 Azure Owner Removed From Application or Service Principal
28268a8f-191f-4c17-85b2-f5aa4fa829c3 Google Cloud DNS Zone Modified or Deleted
fe513c69-734c-4d4a-8548-ac5f609be82b Google Cloud Firewall Modified or Deleted
cd3a808c-c7b7-4c50-a2f3-f4cfcd436435 Google Cloud Kubernetes CronJob
2f0bae2d-bf20-4465-be86-1311addebaa3 Google Cloud Kubernetes Secrets Modified or Deleted
f346bbd5-2c4e-4789-a221-72de7685090d Google Cloud SQL Database Modified or Deleted
6b67c12e-5e40-47c6-b3b0-1e6b571184cc Google Cloud Service Account Modified
4d9f2ee2-c903-48ab-b9c1-8c0f474913d0 Google Cloud Storage Buckets Modified or Deleted
99980a85-3a61-43d3-ac0f-b68d6b4797b1 Google Cloud VPN Tunnel Modified or Deleted
ee2803f0-71c8-4831-b48b-a1fc57601ee4 Google Workspace Application Removed
22f2fb54-5312-435d-852f-7c74f81684ca Google Workspace Application Access Level Modified
16a71777-0b2e-4db7-9888-9d59cb75200b Github Delete Action Invoked
0c9b3bda-41a6-4442-9345-356ae86343dc Kubernetes CronJob/Job Modification
3132570d-cab2-4561-9ea6-1743644b2290 Kubernetes Events Deleted
58d31a75-a4f8-4c40-985b-373d58162ca2 Kubernetes Secrets Modified or Deleted
cf1dbc6b-6205-41b4-9b88-a83980d2255b Okta API Token Revoked
7899144b-e416-4c28-b0b5-ab8f9e0a541d Okta Application Modified or Deleted
457cc9ac-d8e6-4d1d-8c0e-251d0f11a74c Modification or Deletion of an AWS RDS Cluster
"""
_DAILY = """
6393e346-1977-46ef-8987-ad414a145fad AWS ConsoleLogin Failed Authentication
5496ff55-42ec-4369-81cb-00f417029e25 Multifactor Authentication Interrupted
9a60e676-26ac-44c3-814b-0c2a8b977adf User Access Blocked by Azure Conditional Access
5f521e4b-0105-4b72-845b-2198a54487b9 Users Authenticating To Other Azure AD Tenants
340ee172-4b67-4fb4-832f-f961bdc1f3aa Password Reset By User Account
8dee7a0d-43fd-4b3c-8cd1-605e189d195e User State Changed From Guest To Member
542b9912-c01f-4e3f-89a8-014c48cdca7d Azure Device No Longer Managed or Compliant
4d78a000-ab52-4564-88a5-7ab5242b20c7 Change to Authentication Method
70ed1d26-0050-4b38-a599-92c53d57d45a Bitbucket User Login Failure
d3f90469-fb05-42ce-b67d-0fded91bbef3 Bitbucket User Login Failure Via SSH
14701da0-4b0f-4ee6-9c95-2ffb4e73bb9a Okta User Account Locked Out
2b7d6fc0-71ac-4cf7-8ed1-b5788ee5257a Account Lockout
4f77e1d7-3982-4ee0-8489-abf2d6b75284 Sign-ins from Non-Compliant Devices
"""


def _ids(text: str, why: str) -> dict[str, str]:
    return {line.split(" ", 1)[0]: why for line in text.splitlines() if line}


ROUTINE: dict[str, str] = {
    **_ids(_ADMIN, "routine administration: ALA counts it as context and has its own rules for the dangerous forms"),
    **_ids(_DAILY, "it happens to ordinary users every day: ALA counts it as context and alerts on bursts")}
