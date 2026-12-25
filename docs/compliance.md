# Compliance, GRC and auditor guide

ALA supports compliance in three ways. It produces **evidence** that security monitoring works.
It gives **auditors** direct, read-only, tamper-evident access to that evidence. And it tracks
**breach notification duties** against regulatory clocks.

ALA supports your compliance programme; it does not make you compliant on its own. Many controls
need organisational evidence that ALA cannot see. Those controls appear in reports as `info`, for
manual review.

## Frameworks

| Pack (`--framework`) | Framework | Controls mapped | Retention floor | Breach clocks |
|---|---|---|---|---|
| `iso27001_2022` | ISO/IEC 27001:2022 Annex A | 19 | none | none (checked by `breach_timeliness`) |
| `soc2_tsc` | SOC 2 Trust Services Criteria (2017, revised points of focus 2022) | 13 | none | none (checked by `breach_timeliness`) |
| `pci_dss_4_0_1` | PCI DSS v4.0.1 | 18 | 365 days | none (checked by `breach_timeliness`) |
| `dpdp_2023` | India DPDP Act 2023 + DPDP Rules 2025 | 7 | 365 days | Board initial intimation 24 h; detailed report 72 h; affected people 24 h |
| `cert_in_2022` | CERT-In Directions, 28 April 2022 | 3 | 180 days | Report to CERT-In within 6 h |

**Date caveat.** The DPDP Rules were notified in November 2025. Rules 6 (security safeguards) and
7 (breach intimation) apply 18 months later, around **May 2027**. Confirm the current text and
dates with counsel. The 24-hour targets for "without delay" duties are ALA's defaults, not
figures from the Rules.

Frameworks are YAML files in `src/ala/compliance/frameworks/`. Adding one (GDPR, NIST CSF,
HIPAA, RBI or SEBI guidelines) is a data change: list controls, map them to checks, and set the
retention and breach duties.

## Automated checks

Each control maps to one or more checks. A check returns `pass`, `fail`, `warn` or `info`, with
evidence attached:

| Check | Evidence it gathers |
|---|---|
| `log_sources_active`, `parse_quality`, `time_sync` | Every source reported in the period; parse error rate; clock skew |
| `security_monitoring_active`, `detection_coverage`, `ids_coverage` | The pipeline ran; ATT&CK technique coverage; IDS/IPS sources present |
| `alert_triage_sla`, `incident_response`, `feedback_loop` | Time to triage and close by severity; analyst verdicts recorded |
| `privileged_mfa`, `access_review` | Everyone whose role needs it has two-factor sign-in; administrators, custom roles, users and tokens reviewed, with stale ones listed |
| `audit_trail_integrity` | Hash chain verifies and anchors are signed |
| `retention_meets_minimum` | Retention meets the strictest enabled framework |
| `encryption_in_transit`, `encryption_at_rest`, `masking_enabled` | Transport security; field encryption; pseudonymisation for masked roles |
| `model_governance` | Models passed their release gates, or have an approved override with a reason |
| `notification_routes`, `breach_timeliness` | Alert routes configured; breach duties met on time |
| `threat_intel_loaded` | Threat-intel feeds present and fresh |

## The auditor role

Create an auditor account under **Users**, or on the server (this prints a temporary password). Two-factor sign-in
is recommended:

```bash
ala user create --username auditor1 --roles auditor --tenant acme --temporary
```

Auditors can read:

- incidents, detections and rules;
- model status;
- the user list;
- compliance reports;
- the audit trail;
- the change history, with before and after snapshots and a signed export of each change.

Users and IPs appear pseudonymised for auditors on every page and in every export; ALA's own operators
stay readable. The only change an auditor can make is to
**attest** a report, which is itself recorded in the audit trail.

## Reports

From the UI (Compliance tab), the API (`POST /api/v1/compliance/reports`) or the CLI:

```bash
ala compliance report --framework iso27001_2022 --tenant acme --start 2026-10-01 --end 2026-12-31 --format html --out q4.html
ala compliance verify <report-id>          # checks the SHA-256 and Ed25519 signature
```

Every report contains:

- the control status, with evidence;
- SOC metrics: volumes, detections and incidents by severity, time to triage and close, and the
  false-positive rate;
- ATT&CK coverage;
- the result of the audit-chain check.

Before a report is generated, the audit chain is anchored (its head is signed). The report is
then stored with its SHA-256 and an Ed25519 signature. An auditor can verify, at any later time,
that neither the report nor the trail behind it has changed. The tenant's public key is at
`GET /api/v1/keys/public`.

## Audit trail

Every security-relevant action is appended to a per-tenant hash chain. This covers logins,
failed logins, user and token changes, suppressions, verdicts, model approvals, report
generation, attestations, breach tasks and settings changes. Each entry includes the hash of the
previous one. Deleting, reordering or editing a row breaks the chain, and signed anchors detect a
wholesale rewrite.

```bash
ala audit verify --tenant acme      # {"valid": true, "entries": N, ...}
```

## Breaches

An incident responder, SOC L3, SOC manager or administrator declares a breach from an incident (UI, or `POST /api/v1/incidents/{id}/breach`). ALA
then does four things:

1. It starts a clock for every duty in the enabled frameworks, for example CERT-In 6 h and the
   DPDP Board 24 h / 72 h.
2. It e-mails the tenant's `breach_recipients` (CISO, DPO) with the duties and deadlines.
3. It sends a reminder for each open duty 2 hours before its deadline, or at once if the duty
   is already overdue. Reminders are checked every minute by ALA's housekeeping, which runs in
   `ala serve` and in the ingest and correlate workers. A lease makes exactly one process send
   them, and another takes over if that process stops.
4. It records each completed task with who completed it and when, in the audit trail.

The `breach_timeliness` check then reports in every framework whether duties were met on time.

## Retention

The effective retention for a tenant is the **largest** of:

- the tenant's own setting;
- the floors of all enabled frameworks (CERT-In 180 days; PCI DSS and DPDP 365 days).

A daily job deletes events older than that, once per data store. The last run is recorded, so
restarts neither skip it nor repeat it. Every purge is written to the audit trail.

Events that are evidence for a detection are pinned and are never purged. To manage deletion
yourself, set `compliance.retention_purge: false`. The SIEM packs set
400 days on ALA's alert indexes, which covers every enabled floor.

**CERT-In note:** the Directions require logs to be kept within Indian jurisdiction. Choose
storage locations to match.
