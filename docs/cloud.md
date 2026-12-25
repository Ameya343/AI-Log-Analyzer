# Clouds and cloud services

ALA reads the logs of several cloud vendors at the same time and joins what it finds. If somebody signs in to
Entra ID with a stolen password and then creates an access key in AWS, that is one incident, not two.

## What can be connected

Under **Integrations**, choose a vendor, fill in the form and press **Test**. The form shows the steps on the
vendor's side and the least rights that are enough, ready to copy.

| Vendor | What ALA reads | How it signs in |
|---|---|---|
| Amazon Web Services | CloudTrail, GuardDuty, Security Hub, CloudWatch log groups; log buckets with VPC flow, load balancer, CloudFront, WAF, Route 53 Resolver and S3 access logs | Access key, best with a role to assume |
| Microsoft Azure, Entra ID, Microsoft 365 | Sign-ins, directory changes, identity risk, Defender alerts, subscription activity, Microsoft 365 audit log, Log Analytics tables | App registration with client secret (public cloud, US government and China) |
| Google Cloud | Cloud Audit Logs with GKE, VPC flow and firewall logs, Cloud DNS, load balancers, Security Command Center | Service account key |
| Google Workspace | Sign-ins, administrator changes, OAuth grants, Drive and other audit reports | Service account with domain-wide delegation |
| Oracle Cloud | Audit events, service logs such as VCN flow logs | API key of a user |
| Alibaba Cloud | ActionTrail, Security Center alerts | AccessKey of a RAM user |
| IBM Cloud | Activity tracking events and other logs in IBM Cloud Logs | API key of a service ID |
| Okta | System log | API token |
| GitHub | Audit log of an organisation or enterprise (needs Enterprise Cloud) | Access token |

You can add the same vendor more than once, for example for two AWS organisations.

**Another way in.** Cloud logs that already arrive in Splunk, Elastic, Kafka or in files are read as well.
Use the source type `cloud` when several kinds are mixed; ALA then recognises each record. Azure Event Hubs can be
read as Kafka: `bootstrap_servers: NAMESPACE.servicebus.windows.net:9093`, `security_protocol: SASL_SSL`,
`sasl.mechanism: PLAIN`, `sasl.username: $ConnectionString`, and the connection string as `sasl.password`. An event that arrives directly *and*
through a SIEM counts once.

**Other vendors.** A cloud without a form can send its logs through a file, syslog, Kafka or the ALA API. Write
attack patterns for it under **Attack patterns**.

## In the configuration file

The same connections work without the console. The names are those of the form fields:

```yaml
connectors:
  - id: aws-prod
    type: aws                 # aws, azure, gcp, google_workspace, oci, alibaba, ibm, okta, github
    tenant: default
    params:
      regions: "eu-west-1, us-east-1"
      access_key_id: env:ALA_AWS_KEY_ID
      secret_access_key: env:ALA_AWS_SECRET
      role_arn: arn:aws:iam::123456789012:role/ala-log-reader
      external_id: ala-7f3c
      guardduty: true
```

## How it is analysed

Every vendor has its own name for the same act. ALA has one shared name for each of 60 security-relevant kinds of
act, so that one rule covers all vendors. For example:

| Shared name | AWS | Azure / Entra ID | Google Cloud |
|---|---|---|---|
| Create a key | `CreateAccessKey` | Add service principal credentials | `CreateServiceAccountKey` |
| Switch off logging | `StopLogging` | Delete a diagnostic setting | Delete a log sink |
| Open to everybody | `AuthorizeSecurityGroupIngress` from `0.0.0.0/0` | Security rule from any source | Firewall rule from `0.0.0.0/0` |

On top of that come the community rules made for one vendor, the vendor's own findings (GuardDuty, Defender,
Security Command Center, Security Center) and the behaviour of each identity: new regions, new kinds of calls, many
refused calls, bulk reads, a key for an account that was silent for weeks.

Several rules that match one event give **one** alert with several reasons.

## Security of the connections

- **Reading only.** Each connection may make a fixed list of calls to fixed addresses of that vendor
  (`cloud/client.py`). Everything else is refused before it leaves ALA, whatever a setting or an answer says.
- **Only logs come in.** Answers go through the same gate as those of a SIEM. See
  [security.md](security.md#only-logs-come-in).
- **Credentials** are encrypted, never shown again, and are asked for again when you change where they are sent.
- **Give each connection its own identity** with the rights from the form and nothing more.

## Limits you should know

- **Delay.** Vendors deliver late: CloudTrail usually takes minutes, some Microsoft 365 records take hours. ALA
  reads with an overlap to catch late records, but it cannot be faster than the vendor.
- **Large volumes.** `LookupEvents` in AWS and Alibaba allows only a few calls per second and holds management
  events only. For large accounts, read the log bucket instead (*Log buckets* in the form).
- **Costs.** Some vendors charge for reading logs, for example for Log Analytics queries, CloudWatch or downloads
  from a bucket.
- **Secret keys.** The connections need a stored credential. Signing in through the machine's own cloud identity
  (instance role, managed identity) is not supported yet.
- **Not tried on a real account.** All nine connections were tested against stand-in servers built from the vendors'
  documentation, not against live clouds. Press **Test** after setting one up, and look at **Log sources** a few
  minutes later.
