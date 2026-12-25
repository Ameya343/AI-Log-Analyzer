"""One record of every cloud service, cloud application and network device ALA reads, in the format its vendor documents,
with the fields that must come out of it. Used by the parser tests and as seeds for the fuzz tests."""
from __future__ import annotations

import json

SUB = "/SUBSCRIPTIONS/99999999-2222-4333-8444-555555555555/RESOURCEGROUPS/RG1/PROVIDERS/"
S3 = ('79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be DOC-EXAMPLE-BUCKET1 [06/Feb/2026:00:00:38 +0000] '
      '192.0.2.3 {who} {rid} {op} {key} "{req}" {status} {err} 113 - 7 - "-" "{agent}" - '
      's9lzHYrFp76ZVxRcpX9+5cjAnEH2ROuNkd2BHfIa6UkFVdtjf5mKR3/eTPFvsiP/XV/VLi31234= SigV4 ECDHE-RSA-AES128-GCM-SHA256 '
      'AuthHeader DOC-EXAMPLE-BUCKET1.s3.us-west-1.amazonaws.com TLSV1.2 - -')
ALB = ('http 2026-07-02T22:23:00.186641Z app/my-loadbalancer/50dc6c495c0c9188 192.168.131.39:2817 10.0.0.1:80 0.000 0.001 '
       '0.000 200 200 34 366 "GET http://www.example.com:80/?id=1%27%20OR%201=1 HTTP/1.1" "curl/7.46.0" - - '
       'arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/my-targets/73e2d6bc24d8a067 '
       '"Root=1-58337262-36d228ad5d99923122bbe354" "-" "-" 0 2026-07-02T22:22:48.364000Z "forward" "-" "-" "10.0.0.1:80" '
       '"200" "-" "-"')
ELB = ('2026-05-13T23:39:43.945958Z my-loadbalancer 192.168.131.39:2817 10.0.0.1:80 0.000073 0.001048 0.000057 200 200 0 29 '
       '"GET http://www.example.com:80/ HTTP/1.1" "curl/7.38.0" - -')
FRONT = ("#Version: 1.0\n#Fields: date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status cs(Referer) "
         "cs(User-Agent) cs-uri-query\n")
FRONT_ROW = "2026-12-04\t21:02:31\tLAX1\t392\t192.0.2.100\tGET\td111111abcdef8.cloudfront.net\t/index.html\t200\t-\tMozilla/5.0%20(X11)\ta=1"

WAF = {"timestamp": 1766577600000, "formatVersion": 1, "webaclId": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/w/1",
       "terminatingRuleId": "STMTest_SQLi_XSS", "terminatingRuleType": "REGULAR", "action": "BLOCK",
       "terminatingRuleMatchDetails": [{"conditionType": "SQL_INJECTION", "location": "HEADER", "matchedData": ["10", "AND", "1"]}],
       "httpSourceName": "ALB", "httpSourceId": "alb", "ruleGroupList": [], "httpRequest": {
           "clientIp": "203.0.113.7", "country": "AU", "headers": [{"name": "Host", "value": "shop.example"},
                                                                  {"name": "User-Agent", "value": "sqlmap/1.8"}],
           "uri": "/foo", "args": "id=1 UNION SELECT 1", "httpVersion": "HTTP/2.0", "httpMethod": "GET", "requestId": "rid-1"}}
RESOLVER = {"version": "1.100000", "account_id": "123456789012", "region": "us-east-1", "vpc_id": "vpc-1", "query_timestamp":
            "2026-12-24T12:00:00Z", "query_name": "15.3.4.32.in-addr.arpa.", "query_type": "PTR", "query_class": "IN",
            "rcode": "NOERROR", "answers": [{"Rdata": "203.0.113.9.", "Type": "PTR", "Class": "IN"}], "srcaddr": "4.5.64.102",
            "srcport": "56067", "transport": "UDP", "srcids": {"instance": "i-0d15cd0d3EXAMPLE"},
            "firewall_rule_action": "BLOCK", "firewall_rule_group_id": "rslvr-frg-1", "firewall_domain_list_id": "rslvr-fdl-1"}
HUB = {"SchemaVersion": "2018-10-08", "Id": "arn:aws:securityhub:us-east-1:123456789012:subscription/pci/2", "ProductArn":
       "arn:aws:securityhub:us-east-1::product/aws/guardduty", "ProductName": "GuardDuty", "GeneratorId": "gd-1", "AwsAccountId":
       "123456789012", "Types": ["TTPs/Command and Control/CryptoCurrency:EC2-BitcoinTool.B!DNS"], "CreatedAt":
       "2026-12-24T12:00:00Z", "UpdatedAt": "2026-12-24T12:01:00Z", "Severity": {"Label": "HIGH", "Normalized": 70},
       "Title": "Bitcoin-related domain name queried by EC2 instance", "Description": "d", "Resources": [{
           "Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-99999999", "Region": "us-east-1"}]}
CHECK = {**HUB, "Id": "check-1", "ProductName": "Security Hub", "Title": "S3.1 S3 general purpose buckets should have block public "
         "access settings enabled", "Compliance": {"Status": "FAILED"}, "Types": ["Software and Configuration Checks"]}
NSG = {"time": "2026-12-24T12:00:00.000Z", "systemId": "s", "category": "NetworkSecurityGroupFlowEvent", "resourceId":
       SUB + "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/NSG1", "operationName": "NetworkSecurityGroupFlowEvents", "properties": {
           "Version": 2, "flows": [{"rule": "UserRule_DenyAll", "flows": [{"mac": "000D3AF87856", "flowTuples": [
               "1766577600,185.170.185.105,10.2.0.4,35370,23,T,I,D,B,,,,", "1766577601,10.2.0.4,203.0.113.9,55976,443,T,O,A,E,25,3000,31,32000"]}]}]}}
VNET = {"time": "2026-12-24T12:00:00.000Z", "flowLogGUID": "g", "macAddress": "112233445566", "category": "FlowLogFlowEvent",
        "flowLogResourceID": SUB + "MICROSOFT.NETWORK/NETWORKWATCHERS/NW/FLOWLOGS/F", "targetResourceID": "t", "operationName":
        "FlowLogFlowEvent", "flowRecords": {"flows": [{"aclID": "a", "flowGroups": [{"rule": "DefaultRule_AllowInternetOutBound",
            "flowTuples": ["1766577600352,10.0.0.6,52.239.184.180,23956,443,6,O,E,NX,3,767,2,1580"]}]}]}}
VAULT = {"time": "2026-12-24T12:00:00.8570031Z", "resourceId": SUB + "MICROSOFT.KEYVAULT/VAULTS/CONTOSOKEYVAULT", "operationName":
         "SecretGet", "operationVersion": "2016-10-01", "category": "AuditEvent", "resultType": "Success", "resultSignature": "OK",
         "durationMs": "78", "callerIpAddress": "104.40.82.76", "correlationId": "c-1", "identity": {"claim": {
             "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "eva@contoso.com", "appid": "04b0"}},
         "properties": {"clientInfo": "azure-resource-manager/2.0", "requestUri": "https://contoso.vault.azure.net/secrets/db",
                        "id": "https://contoso.vault.azure.net/secrets/db", "httpStatusCode": 200}}
BLOB = {"time": "2026-12-24T12:00:00.4042270Z", "resourceId": SUB + "MICROSOFT.STORAGE/STORAGEACCOUNTS/TESTLOGS/BLOBSERVICES/DEFAULT",
        "category": "StorageRead", "operationName": "GetBlob", "operationVersion": "2017-04-17", "schemaVersion": "1.0",
        "statusCode": 200, "statusText": "Success", "durationMs": 5, "callerIpAddress": "192.0.2.14:11111", "correlationId": "c-2",
        "identity": {"type": "Anonymous"}, "location": "westus", "uri": "https://testlogs.blob.core.windows.net/insights/a.csv",
        "properties": {"accountName": "testlogs", "userAgentHeader": "curl/8", "serviceType": "blob", "objectKey": "/testlogs/a.csv"}}
BLOB_LA = {"TimeGenerated": "2026-12-24T12:00:00Z", "Type": "StorageBlobLogs", "OperationName": "GetBlob", "AuthenticationType": "OAuth",
           "CallerIpAddress": "192.0.2.14:80", "Uri": "https://a.blob.core.windows.net/x", "StatusCode": 403, "StatusText":
           "AuthorizationFailure", "RequesterUpn": "eva@contoso.com", "Category": "StorageRead", "_ResourceId": SUB.lower() + "x"}
AGW = {"timeStamp": "2026-12-24T12:00:00+00:00", "time": "2026-12-24T12:00:00Z", "resourceId": SUB + "MICROSOFT.NETWORK/APPLICATIONGATEWAYS/G",
       "operationName": "ApplicationGatewayAccess", "category": "ApplicationGatewayAccessLog", "properties": {
           "instanceId": "i0", "clientIP": "191.96.249.97", "clientPort": 46886, "httpMethod": "GET", "requestUri": "/phpmyadmin/scripts/setup.php",
           "requestQuery": "x=1", "userAgent": "-", "httpStatus": 404, "receivedBytes": 65, "sentBytes": 553, "host": "shop.example"}}
AGW_WAF = {"time": "2026-12-24T12:00:00Z", "resourceId": SUB + "MICROSOFT.NETWORK/APPLICATIONGATEWAYS/G", "operationName":
           "ApplicationGatewayFirewall", "category": "ApplicationGatewayFirewallLog", "properties": {"clientIp": "203.0.113.7",
           "requestUri": "/?id=1' or 1=1", "ruleSetType": "OWASP", "ruleId": "942130", "action": "Blocked", "hostname": "shop.example",
           "message": "SQL Injection Attack"}}
AZFW = {"time": "2026-12-24T12:00:00Z", "resourceId": SUB + "MICROSOFT.NETWORK/AZUREFIREWALLS/FW", "category": "AZFWNetworkRule",
        "operationName": "AzureFirewallNetworkRuleLog", "properties": {"Protocol": "TCP", "SourceIp": "10.0.0.5", "SourcePort": 40000,
        "DestinationIp": "198.51.100.9", "DestinationPort": 4444, "Action": "Deny", "Policy": "p", "Rule": "r"}}
AKS = {"time": "2026-12-24T12:00:00Z", "category": "kube-audit", "operationName": "Microsoft.ContainerService/managedClusters/diagnosticLogs/Read",
       "resourceId": SUB + "MICROSOFT.CONTAINERSERVICE/MANAGEDCLUSTERS/K", "properties": {"log": json.dumps({
           "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": "a-1", "stage": "ResponseComplete",
           "requestURI": "/api/v1/namespaces/default/pods/web/exec?command=sh", "verb": "create", "user": {"username": "eva@contoso.com"},
           "sourceIPs": ["203.0.113.7"], "objectRef": {"resource": "pods", "namespace": "default", "name": "web", "subresource": "exec"},
           "responseStatus": {"code": 101}, "requestReceivedTimestamp": "2026-12-24T12:00:00Z"})}}
DEFENDER = {"@odata.type": "#microsoft.graph.security.alert", "id": "da-1", "title": "Suspicious PowerShell command line", "severity": "high",
            "category": "Execution", "serviceSource": "microsoftDefenderForEndpoint", "createdDateTime": "2026-12-24T12:00:00Z",
            "mitreTechniques": ["T1059.001"], "evidence": [
                {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "ws01.contoso.com"},
                {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": {"userPrincipalName": "eva@contoso.com"}},
                {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": "203.0.113.7"}]}
CLOUD_ALERT = {"id": "/subscriptions/9/x", "name": "2518", "type": "Microsoft.Security/Locations/alerts", "properties": {
    "alertDisplayName": "Digital currency mining related behavior detected", "alertType": "VM_CryptoCoinMiner", "severity": "High",
    "compromisedEntity": "vm1", "timeGeneratedUtc": "2026-12-24T12:00:00Z", "intent": "Execution", "status": "Active", "entities": []}}
RISK = {"id": "r-1", "riskEventType": "unfamiliarFeatures", "riskLevel": "high", "riskState": "atRisk", "ipAddress": "203.0.113.7",
        "activityDateTime": "2026-12-24T12:00:00Z", "userPrincipalName": "eva@contoso.com", "location": {"countryOrRegion": "KP"}}
_LOG = "projects/demo/logs/"
GCP_FLOW = {"insertId": "g1", "logName": _LOG + "compute.googleapis.com%2Fvpc_flows", "timestamp": "2026-12-24T12:00:05Z", "resource": {
    "type": "gce_subnetwork", "labels": {"project_id": "demo"}}, "jsonPayload": {"connection": {"src_ip": "10.10.0.2", "src_port": 40112,
    "dest_ip": "203.0.113.9", "dest_port": 443, "protocol": 6}, "bytes_sent": "4500", "packets_sent": "9", "reporter": "SRC",
    "start_time": "2026-12-24T12:00:00Z", "end_time": "2026-12-24T12:00:04Z", "src_instance": {"vm_name": "vm-1"}}}
GCP_FW = {"insertId": "g2", "logName": _LOG + "compute.googleapis.com%2Ffirewall", "timestamp": "2026-12-24T12:00:05Z", "resource": {
    "type": "gce_subnetwork", "labels": {"project_id": "demo"}}, "jsonPayload": {"connection": {"src_ip": "203.0.113.7", "src_port": 61000,
    "dest_ip": "10.10.0.99", "dest_port": 22, "protocol": 6}, "disposition": "DENIED", "rule_details": {"reference":
    "network:default/firewall:deny-ssh"}, "instance": {"vm_name": "vm-1"}}}
GCP_DNS = {"insertId": "g3", "logName": _LOG + "dns.googleapis.com%2Fdns_queries", "timestamp": "2026-12-24T12:00:05Z", "resource": {
    "type": "dns_query", "labels": {"project_id": "demo"}}, "jsonPayload": {"queryName": "bad.example.", "queryType": "A", "responseCode":
    "NOERROR", "rdata": "bad.example.\t300\tIN\ta\t198.51.100.9", "sourceIP": "10.10.0.2", "vmInstanceName": "123.vm-1"}}
GCP_LB = {"insertId": "g4", "logName": _LOG + "requests", "timestamp": "2026-12-24T12:00:05Z", "resource": {"type": "http_load_balancer",
          "labels": {"project_id": "demo"}}, "httpRequest": {"requestMethod": "POST", "requestUrl": "https://shop.example/login",
          "status": 403, "userAgent": "sqlmap/1.8", "remoteIp": "203.0.113.7", "serverIp": "10.0.0.4"}, "jsonPayload": {
          "enforcedSecurityPolicy": {"name": "p", "outcome": "DENY"}}}
SCC = {"finding": {"name": "organizations/1/sources/2/findings/3", "category": "Malware: Cryptomining Bad Domain", "state": "ACTIVE",
       "severity": "HIGH", "findingClass": "THREAT", "eventTime": "2026-12-24T12:00:00Z", "resourceName": "//compute.googleapis.com/x",
       "access": {"principalEmail": "eva@example.com", "callerIp": "203.0.113.7"}}, "resource": {"projectDisplayName": "demo"}}
OCI_AUDIT = {"eventType": "com.oraclecloud.IdentityControlPlane.CreateUser", "cloudEventsVersion": "0.1", "eventTypeVersion": "2.0", "source":
             "IdentityControlPlane", "eventId": "o-1", "eventTime": "2026-12-24T12:00:00Z", "data": {"eventName": "CreateUser",
             "compartmentId": "ocid1.tenancy.oc1..a", "compartmentName": "root", "resourceName": "backdoor", "resourceId": "ocid1.user.oc1..n",
             "identity": {"principalName": "eva", "principalId": "ocid1.user.oc1..e", "ipAddress": "203.0.113.7", "userAgent": "OCI-CLI/3"},
             "request": {"action": "POST", "path": "/20160918/users"}, "response": {"status": "200"}}}
OCI_FLOW = {"id": "f1", "time": "2026-12-24T12:00:00Z", "type": "com.oraclecloud.vcn.flowlogs.DataEvent", "source": "ocid1.vnic", "specversion":
            "1.0", "data": {"action": "REJECT", "bytesOut": 40, "destinationAddress": "10.0.0.4", "destinationPort": 3389, "startTime": 1766577600,
            "endTime": 1766577660, "packets": 1, "protocol": 6, "protocolName": "TCP", "sourceAddress": "203.0.113.7", "sourcePort": 40000,
            "status": "OK", "version": "2"}}
ALI = {"eventId": "al-1", "eventVersion": "1", "eventSource": "ram.aliyuncs.com", "serviceName": "Ram", "eventName": "CreateAccessKey",
       "eventRW": "Write", "eventType": "ApiCall", "eventTime": "2026-12-24T12:00:00Z", "acsRegion": "cn-hangzhou", "sourceIpAddress":
       "203.0.113.7", "userAgent": "AlibabaCloud (Linux)", "userIdentity": {"type": "ram-user", "principalId": "28", "accountId": "12",
       "userName": "eva"}, "requestParameters": {"UserName": "x"}}
ALI_LOGIN = {**ALI, "eventId": "al-2", "eventName": "ConsoleSignin", "eventSource": "signin.aliyun.com", "serviceName": "AasCustomer",
             "eventType": "ConsoleSignin", "userIdentity": {"type": "root-account", "principalId": "12", "accountId": "12", "sessionContext": {
                 "attributes": {"mfaAuthenticated": "false"}}}}
ALI_ALERT = {"Id": 7, "AlarmEventName": "Suspicious process - Mining program", "AlarmEventNameDisplay": "Mining program", "Level": "serious",
             "AlarmEventTypeDisplay": "Malicious process", "InstanceName": "web-1", "IntranetIp": "10.0.0.8", "LastTimeStamp": 1766577600000}
IBM = {"eventTime": "2026-12-24T12:00:00.00+0000", "action": "iam-identity.user-apikey.create", "outcome": "success", "message": "IAM Identity: create",
       "initiator": {"id": "IBMid-1", "name": "eva@example.com", "typeURI": "service/security/account/user", "host": {"address": "203.0.113.7",
       "agent": "curl/8"}}, "target": {"id": "crn:v1:bluemix:public:iam-identity::a/" + "ab" * 16 + "::apikey:A-1", "name": "k"},
       "reason": {"reasonCode": 201, "reasonType": "Created"}, "severity": "normal", "correlationId": "ib-1"}
M365_RULE = {"CreationTime": "2026-12-24T12:00:00", "Id": "m-1", "Operation": "New-InboxRule", "OrganizationId": "t-1", "RecordType": 1,
             "ResultStatus": "True", "UserKey": "k", "UserType": 2, "Workload": "Exchange", "ClientIP": "[2001:db8::7]:443", "ObjectId":
             "eva\\rule", "UserId": "eva@contoso.com", "Parameters": [{"Name": "ForwardTo", "Value": "drop@evil.example"},
             {"Name": "DeleteMessage", "Value": "True"}]}
M365_LOGIN = {"CreationTime": "2026-12-24T12:00:00", "Id": "m-2", "Operation": "UserLoginFailed", "OrganizationId": "t-1", "Workload":
              "AzureActiveDirectory", "ClientIP": "203.0.113.7:4711", "UserId": "eva@contoso.com", "LogonError": "InvalidUserNameOrPassword",
              "ResultStatus": "Success", "ExtendedProperties": [{"Name": "UserAgent", "Value": "BAV2ROPC"}]}
WS = {"kind": "admin#reports#activity", "id": {"time": "2026-12-24T12:00:00.000Z", "uniqueQualifier": "-77", "applicationName": "login",
      "customerId": "C1"}, "actor": {"email": "eva@example.com", "profileId": "1"}, "ipAddress": "203.0.113.7", "events": [
          {"type": "login", "name": "login_failure", "parameters": [{"name": "login_type", "value": "google_password"}]}]}
WS_LOG = {"insertId": "w2", "logName": "organizations/1/logs/cloudaudit.googleapis.com%2Factivity", "timestamp": "2026-12-24T12:00:00Z", "resource": {
    "type": "audited_resource"}, "protoPayload": {"serviceName": "admin.googleapis.com", "methodName": "google.admin.AdminService.assignRole",
    "authenticationInfo": {"principalEmail": "eva@example.com"}, "requestMetadata": {"callerIp": "203.0.113.7"}, "metadata": {"event": [
        {"eventName": "ASSIGN_ROLE", "eventType": "DELEGATED_ADMIN_SETTINGS", "parameter": [{"name": "USER_EMAIL", "value": "x@example.com"}]}]}}}
OKTA = {"uuid": "ok-1", "published": "2026-12-24T12:00:00.000Z", "eventType": "user.session.start", "severity": "WARN", "displayMessage":
        "User login to Okta", "actor": {"id": "00u1", "type": "User", "alternateId": "eva@example.com"}, "client": {"ipAddress": "203.0.113.7",
        "userAgent": {"rawUserAgent": "python-requests/2.31"}, "geographicalContext": {"city": "Riga", "geolocation": {"lat": 56.9, "lon": 24.1}}},
        "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"}, "target": [{"id": "1", "type": "User", "alternateId": "eva@example.com"}]}
GITHUB = {"@timestamp": 1766577600000, "_document_id": "gh-1", "action": "org.disable_two_factor_requirement", "actor": "eva", "actor_ip":
          "203.0.113.7", "actor_location": {"country_code": "US"}, "org": "acme", "user_agent": "Mozilla/5.0"}
BITBUCKET = {"auditType": {"action": "Repository deleted", "category": "Repositories"}, "author": {"name": "eva", "type": "NORMAL"},
             "source": "203.0.113.7", "timestamp": {"epochSecond": 1766577600, "nano": 5}}

# name: (source type, record, what must come out, whether the automatic source type can know it)
SAMPLES: dict[str, tuple[str, object, dict[str, object], bool]] = {
    "s3 anonymous read": ("aws_s3_access", S3.format(who="-", rid="3E57427F3EXAMPLE", op="REST.GET.OBJECT", key="backup%2Fdb.sql",
        req="GET /DOC-EXAMPLE-BUCKET1/backup/db.sql HTTP/1.1", status=200, err="-", agent="S3Console/0.4"), {
        "source.ip": "192.0.2.3", "event.action": "REST.GET.OBJECT", "file.path": "s3://DOC-EXAMPLE-BUCKET1/backup/db.sql",
        "ala.anonymous": True, "http.response.status_code": 200, "event.outcome": "success", "ala.cloud_action": "storage.read",
        "user_agent.original": "S3Console/0.4", "@timestamp": "2026-02-06T00:00:38"}, True),
    "s3 denied delete": ("aws_s3_access", S3.format(who="arn:aws:iam::123456789012:user/eva", rid="3E57427F3EXAMPLF",
        op="REST.DELETE.OBJECT", key="a.txt", req="DELETE /a.txt HTTP/1.1", status=403, err="AccessDenied", agent="aws-cli/2"), {
        "user.name": "eva", "error.code": "AccessDenied", "event.outcome": "failure", "event.type": ["change"], "ala.anonymous": None}, True),
    "application load balancer": ("aws_alb", ALB, {"source.ip": "192.168.131.39", "http.request.method": "GET", "url.domain":
        "www.example.com", "http.response.status_code": 200, "user_agent.original": "curl/7.46.0", "ala.category": "http"}, True),
    "classic load balancer": ("aws_elb", ELB, {"source.ip": "192.168.131.39", "http.response.status_code": 200, "url.path": "/"}, True),
    "waf block": ("aws_waf", WAF, {"source.ip": "203.0.113.7", "rule.id": "STMTest_SQLi_XSS", "url.domain": "shop.example",
        "user_agent.original": "sqlmap/1.8", "url.query": "id=1 UNION SELECT 1", "event.type": ["denied"]}, True),
    "resolver": ("aws_route53_resolver", RESOLVER, {"dns.question.name": "15.3.4.32.in-addr.arpa", "source.ip": "4.5.64.102",
        "cloud.account.id": "123456789012", "cloud.instance.id": "i-0d15cd0d3EXAMPLE", "event.type": ["denied"], "ala.category": "dns"}, True),
    "security hub threat": ("aws_securityhub", HUB, {"host.name": "i-99999999", "cloud.region": "us-east-1", "event.kind": "alert",
        "cloud.account.id": "123456789012"}, True),
    "security hub check": ("aws_securityhub", CHECK, {"event.action": "compliance-check", "event.outcome": "failure"}, True),
    "network security group flow": ("azure_nsg_flow", NSG, {"source.ip": "185.170.185.105", "destination.port": 23, "event.action":
        "azure-flow-denied", "rule.name": "UserRule_DenyAll", "network.direction": "inbound", "cloud.provider": "azure"}, True),
    "virtual network flow": ("azure_vnet_flow", VNET, {"source.ip": "10.0.0.6", "destination.ip": "52.239.184.180", "destination.port": 443,
        "network.transport": "tcp", "event.action": "azure-flow-allowed", "@timestamp": "2025-12-24T12:00:00.352"}, True),
    "key vault": ("azure_resource", VAULT, {"user.name": "eva@contoso.com", "source.ip": "104.40.82.76", "event.action": "SecretGet",
        "ala.cloud_action": "secret.read", "event.outcome": "success", "ala.service": "keyvault"}, True),
    "storage anonymous": ("azure_resource", BLOB, {"source.ip": "192.0.2.14", "ala.anonymous": True, "ala.cloud_action": "storage.read",
        "url.original": "https://testlogs.blob.core.windows.net/insights/a.csv", "event.type": ["access"]}, True),
    "storage in log analytics": ("azure_resource", BLOB_LA, {"user.name": "eva@contoso.com", "event.outcome": "failure"}, True),
    "application gateway": ("azure_resource", AGW, {"source.ip": "191.96.249.97", "http.response.status_code": 404, "url.path":
        "/phpmyadmin/scripts/setup.php", "url.query": "x=1", "ala.category": "http"}, True),
    "application gateway waf": ("azure_resource", AGW_WAF, {"source.ip": "203.0.113.7", "event.type": ["denied"]}, True),
    "azure firewall": ("azure_resource", AZFW, {"destination.port": 4444, "source.ip": "10.0.0.5", "ala.category": "firewall",
        "event.type": ["connection", "denied"]}, True),
    "aks audit": ("azure_resource", AKS, {"user.name": "eva@contoso.com", "source.ip": "203.0.113.7", "ala.cloud_action": "container.exec"}, True),
    "defender alert": ("ms_defender", DEFENDER, {"host.name": "ws01.contoso.com", "user.name": "eva@contoso.com", "source.ip": "203.0.113.7",
        "event.kind": "alert"}, True),
    "defender for cloud": ("ms_defender", CLOUD_ALERT, {"host.name": "vm1", "event.kind": "alert"}, True),
    "entra risk": ("entra_risk", RISK, {"user.name": "eva@contoso.com", "source.ip": "203.0.113.7", "ala.risk_level": "high",
        "source.geo.country_iso_code": "KP"}, True),
    "gcp vpc flow": ("gcp_log", GCP_FLOW, {"source.ip": "10.10.0.2", "destination.port": 443, "network.transport": "tcp",
        "cloud.instance.name": "vm-1", "cloud.project.id": "demo"}, True),
    "gcp firewall": ("gcp_log", GCP_FW, {"source.ip": "203.0.113.7", "destination.port": 22, "rule.name": "network:default/firewall:deny-ssh"}, True),
    "gcp dns": ("gcp_log", GCP_DNS, {"dns.question.name": "bad.example", "source.ip": "10.10.0.2"}, True),
    "gcp load balancer": ("gcp_log", GCP_LB, {"source.ip": "203.0.113.7", "http.response.status_code": 403, "url.domain": "shop.example",
        "event.type": ["denied"]}, True),
    "security command center": ("gcp_scc", SCC, {"user.name": "eva@example.com", "source.ip": "203.0.113.7", "event.kind": "alert"}, True),
    "oracle audit": ("oci", OCI_AUDIT, {"user.name": "eva", "source.ip": "203.0.113.7", "ala.cloud_action": "user.create",
        "cloud.account.name": "root", "event.outcome": "success"}, True),
    "oracle flow": ("oci", OCI_FLOW, {"source.ip": "203.0.113.7", "destination.port": 3389, "network.transport": "tcp"}, True),
    "alibaba key": ("alibaba", ALI, {"user.name": "eva", "ala.cloud_action": "key.create", "cloud.region": "cn-hangzhou",
        "cloud.account.id": "12"}, True),
    "alibaba root login": ("alibaba", ALI_LOGIN, {"user.name": "root", "event.category": ["authentication"], "ala.mfa_used": False}, True),
    "alibaba alert": ("alibaba", ALI_ALERT, {"host.name": "web-1", "host.ip": "10.0.0.8", "event.kind": "alert"}, True),
    "ibm key": ("ibm", IBM, {"user.name": "eva@example.com", "source.ip": "203.0.113.7", "ala.cloud_action": "key.create",
        "cloud.account.id": "ab" * 16}, True),
    "ibm exported line": ("ibm", {"_line": json.dumps(IBM), "_app": "x"}, {"user.name": "eva@example.com", "ala.cloud_action": "key.create"}, True),
    "exchange inbox rule": ("m365", M365_RULE, {"source.ip": "2001:db8::7", "user.name": "eva@contoso.com", "ala.cloud_action": "mail.rule",
        "event.category": ["email"], "event.outcome": "success"}, True),
    "microsoft 365 failed sign-in": ("m365", M365_LOGIN, {"source.ip": "203.0.113.7", "event.outcome": "failure", "error.code":
        "InvalidUserNameOrPassword", "user_agent.original": "BAV2ROPC", "event.category": ["authentication"]}, True),
    "microsoft 365 export": ("m365", {"RecordType": 1, "AuditData": json.dumps(M365_RULE)}, {"ala.cloud_action": "mail.rule"}, False),
    "workspace failed login": ("google_workspace", WS, {"user.name": "eva@example.com", "event.outcome": "failure", "source.ip": "203.0.113.7",
        "event.category": ["authentication"]}, True),
    "workspace in cloud logging": ("google_workspace", WS_LOG, {"ala.cloud_action": "role.grant", "user.target.name": "x@example.com"}, True),
    "okta failed login": ("okta", OKTA, {"user.name": "eva@example.com", "event.outcome": "failure", "source.geo.city_name": "Riga",
        "event.reason": "INVALID_CREDENTIALS"}, True),
    "okta through eventbridge": ("okta", {"version": "0", "id": "e", "detail-type": "SystemLog", "source": "aws.partner/okta.com/x/y",
        "detail": OKTA}, {"user.name": "eva@example.com", "event.outcome": "failure"}, False),
    "github": ("github", GITHUB, {"user.name": "eva", "ala.cloud_action": "mfa.disable", "cloud.account.id": "acme",
        "source.geo.country_iso_code": "US"}, True),
    "bitbucket": ("bitbucket", BITBUCKET, {"user.name": "eva", "ala.cloud_action": "storage.delete"}, False),
}

_FG = ('date=2026-12-24 time=12:00:00 devname="fw1" devid="FGT1" tz="+0000" logid="{id}" type="{type}" subtype="{sub}" level="notice" vd="root" ')
DEVICES: dict[str, tuple[str, object, dict[str, object], bool]] = {
    "asa built": ("syslog", "<166>Dec 24 12:00:00 asa1 %ASA-6-302013: Built inbound TCP connection 42 for outside:203.0.113.7/4242 "
        "(203.0.113.7/4242) to inside:10.0.0.9/22 (10.0.0.9/22)", {"ala.product": "cisco", "source.ip": "203.0.113.7", "destination.ip":
        "10.0.0.9", "destination.port": 22, "host.name": "asa1", "ala.category": "firewall"}, True),
    "ios failed login": ("syslog", "<189>Dec 24 12:00:00 sw1 45: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: eva] [Source: 203.0.113.7] "
        "[localport: 22] [Reason: Login Authentication Failed]", {"ala.product": "cisco", "user.name": "eva", "source.ip": "203.0.113.7",
        "event.outcome": "failure"}, True),
    "ios command": ("syslog", "<189>Dec 24 12:00:00 sw1 %PARSER-5-CFGLOG_LOGGEDCMD: User:eva  logged command:no logging buffered", {
        "process.command_line": "no logging buffered", "user.name": "eva", "ala.category": "network_device_command"}, True),
    "esxi command": ("syslog", "<14>2026-12-24T12:00:00.000Z esx1 shell[2099]: [root]: esxcli system syslog config set --loghost=", {
        "ala.product": "esxi", "process.command_line": "esxcli system syslog config set --loghost=", "user.name": "root",
        "ala.category": "process_creation"}, True),
    "an ordinary percent sign": ("syslog", "<14>Dec 24 12:00:00 web1 backup[7]: %%80 of the disk is used", {"ala.product": "linux",
        "process.name": "backup"}, True),
    "fortigate deny": ("fortigate", _FG.format(id="0000000013", type="traffic", sub="forward") + 'srcip=10.0.0.5 srcport=40000 '
        'dstip=203.0.113.9 dstport=4444 proto=6 action="deny" policyid=0 service="tcp/4444" sentbyte=0 rcvdbyte=0', {"host.name": "fw1",
        "source.ip": "10.0.0.5", "destination.port": 4444, "network.transport": "tcp", "ala.category": "firewall"}, False),
    "fortigate admin login": ("fortigate", _FG.format(id="0100032002", type="event", sub="system") + 'logdesc="Admin login failed" '
        'user="admin" srcip=203.0.113.7 action="login" status="failed" msg="Administrator admin login failed"', {"user.name": "admin",
        "event.outcome": "failure", "event.category": ["authentication"], "source.ip": "203.0.113.7"}, False),
}
