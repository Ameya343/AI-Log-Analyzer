# ALA SRS v2 addendum

This addendum updates the *AI Log Analyzer: SRS, Architecture and Workflow* document (v1). It does
three things:

- records how the v1 open questions were answered,
- adds the requirements those answers created,
- maps every requirement area to the code and tests that implement it.

Where this addendum and v1 disagree, the addendum wins.

## 1. Decisions on the v1 open questions

| # | Open question (v1) | Decision |
|---|---|---|
| D1 | Which SIEMs are in scope first? | **All three**: Splunk, Wazuh and Elastic, with OpenSearch as a fourth since the Wazuh indexer is OpenSearch. Each is both a log source (connector) and an alert destination (output). |
| D2 | Expected volume? | Normal daily volume **plus spikes**, and logs from horizontally scaled systems, such as many identical pods or hosts sending at once. ALA scales out (D8) and absorbs spikes through the bus and connector checkpoints. |
| D3 | Product or single organisation? | **Multi-tenant product** that a single organisation can also run (`mode: single`). Tenants are isolated by key, by data, by RBAC scope and by audit chain. |
| D4 | Cloud or on-prem? | **Both.** A single node runs on a VM or laptop; the Docker Compose files and the Helm chart cover cloud and on-prem Kubernetes. |
| D5 | Use an LLM? | **Yes, optional and advisory.** A local model is the default (Ollama or another OpenAI-compatible local server). ALA recommends the best model the machine can run. Claude or another hosted API can be used if an admin explicitly allows remote processing. See FR-LLM. |
| D6 | Audience: college, research or industry? | **All three.** Simulated organisations, reproducible seeds and offline operation serve teaching and research; production hardening serves industry. |
| D7 | Compliance? | **Yes:** auditor access and reports, GRC support, and alignment with ISO 27001:2022, SOC 2, PCI DSS 4.0.1, India's DPDP Act 2023 / DPDP Rules 2025, and the CERT-In Directions 2022. See FR-GRC. |
| D8 | Scale-out design | Kafka (or Redpanda) bus plus PostgreSQL. The tiers (ingest, detect, correlate) scale independently; detect state is partitioned by routing key. See FR-SCALE. |
| D9 | Security of ALA itself | Treated as a first-class requirement: ALA must not become a way into the networks it watches. See FR-SEC and [security.md](security.md). |
| D10 | Network traffic | **Wireshark / packet captures are in scope.** ALA reads pcap and pcapng, captures live through tshark/dumpcap, and pivots back into Wireshark. See FR-PCAP. |
| D11 | Whole-environment view | An entity graph across hosts, users, networks, IDS/IPS sensors and clouds. It shows suspicious as well as normal relationships. See FR-GRAPH. |
| D12 | Notifications | E-mail to admins for alerts and breaches, plus Slack, Teams, webhooks and tickets. See FR-NOTIFY. |
| D13 | Testing | Automated tests cover every requirement area: almost 30,000 in all. Most are generated property, differential, access-control and fuzz tests. Models also have release gates. See [testing.md](testing.md). |
| D14 | GUI | **One web console**, connected directly to the orchestrator. It connects LLMs, SIEMs and other APIs (by webhook), manages ATT&CK data and new attack patterns, and answers questions. See FR-GUI. |
| D15 | Languages | **Each language does one job:** JavaScript is the GUI, Python the orchestrator and assistant, Rust the fast log shipper, Go the endpoint agent and Java the SIEM integration library. See FR-CLI. |
| D16 | What may the assistant do? | **Read only; it suggests actions.** Each suggestion shows why, with pros and cons, and needs a ticked box. ALA takes a snapshot before the change, so it can be rolled back and audited. See FR-CHG. |
| D17 | Sign-in and sign-up | **Pages for both, with a password.** A sign-up is a request that an administrator approves. ALA watches a network, so nobody can let themselves in. See FR-ACC. |
| D18 | Storing login data | **Username, e-mail address and password hash are encrypted, with keys protected by post-quantum cryptography** (ML-KEM-1024 together with X25519). The password itself is hashed, not encrypted, because a password that can be decrypted can be stolen. See FR-ACC. |
| D19 | Fetching from other systems | **Only logs are taken.** Everything else is refused, and the refusal is visible. See FR-GATE. |
| D20 | Prompt injection | **Assume that the model can be fooled**, and limit by fixed rules what that achieves. See FR-LLM-6 and FR-LLM-7. |
| D21 | Who creates accounts? | **Only administrators, and at most two per organisation.** This changes D17: the page for requesting an account still exists but is off by default. See FR-ACC and FR-ROLE. |
| D22 | Roles | **Built-in and custom.** Built-in roles include administrator, incident responder and SOC L1, L2 and L3. A role is a set of privileges plus rules that limit them. See FR-ROLE. |
| D23 | Console design | **One menu grouped by task, an overview page first,** light and dark, usable on a phone, and only the pages the role includes. See FR-GUI. |
| D24 | Clouds | **Several vendors at once, by reading their logs directly:** AWS, Azure with Entra ID and Microsoft 365, Google Cloud, Google Workspace, Oracle, Alibaba, IBM, Okta and GitHub. See FR-CLOUD. |
| D25 | Rules for all of ATT&CK | **A rule wherever logs can show the technique, and MITRE's guidance for the rest.** 612 of 706 techniques have a rule. 74 happen on the attacker's own systems and 20 leave no reliable trace; a rule for those would only pretend. See FR-RULE. |
| D26 | Content in the SIEM | **ALA creates dashboards, alerts and rules in the SIEM itself,** after a preview, and can undo it. See FR-SIEM. |

## 2. New and changed requirements

"Must" means the release is blocked without it. "Should" means it is expected but can be
deferred with a recorded reason.

### FR-LLM: AI assistant

- **FR-LLM-1** Must: the assistant is optional and off by default. Its output is advisory only. It
  can never change a score, verdict, suppression or model.
- **FR-LLM-2** Must support three provider types: local Ollama, any OpenAI-compatible server
  (llama.cpp, LM Studio, vLLM or a hosted API), and Claude through the official Anthropic SDK.
- **FR-LLM-3** Must refuse to send log data to a remote model unless `llm.allow_remote: true`.
  Ollama "cloud" models count as remote. With remote use enabled, users and IPs are pseudonymised
  by default (`mask_remote`).
- **FR-LLM-4** Must harden prompts against injection from log content: fences, an untrusted-data
  declaration, instruction scrubbing and secret scrubbing. Answers must cite only evidence IDs
  that were supplied to the model.
- **FR-LLM-5** Should recommend the best local model the machine can run, based on RAM, VRAM and
  benchmark scores (`ala llm recommend`). It should also measure candidate models on ALA's own task
  (`ala llm benchmark`).

- **FR-LLM-6** Must hold back any model suggestion that hides something (closing, suppressing, switching off a
  rule, a harmless verdict) unless verdicts given by people already support it, and always when the data
  contained injected text.
- **FR-LLM-7** Must show facts from ALA's own records next to a model's answer, including serious open incidents
  that the answer leaves out.

### FR-ACC: accounts

- **FR-ACC-1** Must let only administrators create accounts. An organisation may allow people to request one; such an
  account cannot sign in until an administrator approves it and chooses its role.
- **FR-ACC-2** Must require a one-time setup code, shown only by the server, to create the first administrator.
- **FR-ACC-3** Must encrypt usernames, e-mail addresses, password hashes and MFA secrets at rest, with keys
  wrapped by a hybrid of a post-quantum and a classical algorithm. Passwords must never be stored in a form that
  can be reversed.
- **FR-ACC-4** Must not reveal, through sign-in or sign-up answers, whether an account, e-mail address or
  organisation exists.
- **FR-ACC-5** Must upgrade existing databases without losing accounts, and refuse to start with the wrong master
  key.
- **FR-ACC-6** Must give a new or reset account a temporary password that is shown once, expires, and opens nothing
  except the page for choosing an own password.

### FR-ROLE: roles

- **FR-ROLE-1** Must limit an organisation to two administrators and keep at least one, also under simultaneous
  requests and with several servers.
- **FR-ROLE-2** Must offer built-in roles: administrator, incident responder, SOC L1, L2 and L3, threat hunter,
  detection engineer, SOC manager, security analyst, auditor and viewer.
- **FR-ROLE-3** Must let administrators create roles from a list of privileges and rules. The privileges for managing
  users, roles and organisations cannot be part of them.
- **FR-ROLE-4** Must enforce the rules of a role (highest severity, days of suppression, hidden names, two-factor
  sign-in, idle time) in the API and not only in the console.
- **FR-ROLE-5** Must apply a changed role to its users' next request.

### FR-GATE: only logs come in

- **FR-GATE-1** Must limit connectors to searching named log indexes. Settings that could run commands or read
  system data must be refused when they are saved.
- **FR-GATE-2** Must accept only bounded answers that contain log records, keep only their log fields, and not
  store what it refuses. Health must show each refusal and its reason.
- **FR-GATE-3** Must not let a foreign log set ALA's own fields, or pass itself off as one of ALA's own alerts.

### FR-CLOUD: clouds and cloud services

- **FR-CLOUD-1** Must read the audit, identity, network and security logs of several cloud vendors at the same time, each with
  read-only rights that the form names.
- **FR-CLOUD-2** Must call only a fixed list of reading calls at the vendor's own addresses. One vendor that fails must not
  stop the others.
- **FR-CLOUD-3** Must give the same act the same name at every vendor, so that one rule and one incident can span
  clouds.
- **FR-CLOUD-4** Must count an event once when it arrives by two routes.

### FR-RULE: detection rules

- **FR-RULE-1** Must show for each ATT&CK technique whether a rule or model looks for it, and MITRE's guidance where
  none can.
- **FR-RULE-2** Must include the community rules with author and licence, load newer releases, and let each
  organisation switch single rules off.
- **FR-RULE-3** Must run rules from outside safely: a pattern may not stall the analysis, and an archive may not write
  outside its folder.

### FR-SIEM: dashboards, alerts and rules in the SIEM

- **FR-SIEM-1** Must create dashboards, alerts and translated detection rules in Splunk, Elastic, OpenSearch and Wazuh, or
  give them as files.
- **FR-SIEM-2** Must show a preview, need a confirmation, take a snapshot, write all or nothing, and be able to undo
  and remove.
- **FR-SIEM-3** Must never change an object that ALA did not make.
- **FR-SIEM-4** Must leave out a rule that a SIEM cannot express exactly, and say why.
- **FR-SIEM-5** Must not analyse its own alerts again, by whatever route they return, and must count a finding once that
  both ALA and its rule in the SIEM made.

### FR-PCAP: packet captures and Wireshark

- **FR-PCAP-1** Must read pcap and pcapng safely: bounds-checked, size-capped, with no crash on
  malformed input.
- **FR-PCAP-2** Must turn packets into ECS events (flows, DNS, HTTP, TLS) that enter the normal
  pipeline.
- **FR-PCAP-3** Must detect packet-level attacks that logs cannot show: ARP poisoning, DNS
  spoofing races and unsolicited answers, cleartext logins, and non-DNS traffic on port 53.
- **FR-PCAP-4** Should capture live through dumpcap/tshark with argument-safe invocation and a
  ring buffer.
- **FR-PCAP-5** Should export per-incident Wireshark display filters and colouring rules.

### FR-GRAPH: environment graph

- **FR-GRAPH-1** Must build entity nodes and relationship edges across hosts, users, IPs,
  networks, IDS sensors and cloud identities, for each tenant.
- **FR-GRAPH-2** Must classify each node and edge as alerted, at-risk, novel or baseline, so that
  normal behaviour is visible as well as suspicious behaviour.
- **FR-GRAPH-3** Must show attack paths from suspicious entities to critical assets, and risk
  propagation (personalised PageRank).
- **FR-GRAPH-4** Must never mix tenants in one graph view.

### FR-GRC: compliance and audit

- **FR-GRC-1** Must provide an `auditor` role. It can read reports, the audit trail and evidence
  with masked personal data, and it cannot change anything except recording an attestation.
- **FR-GRC-2** Must generate per-framework, per-period reports (HTML, CSV, JSON). Each report
  shows control status, evidence and SOC metrics, and is signed with Ed25519 and hashed with
  SHA-256.
- **FR-GRC-3** Must keep a tamper-evident audit trail: a hash chain per tenant with signed
  anchors. Concurrent writers must not be able to fork the chain.
- **FR-GRC-4** Must track breach declarations with regulatory clocks and tasks (for example the
  6-hour CERT-In report and the DPDP Rule 7 notice).
- **FR-GRC-5** Must enforce retention floors from the enabled frameworks (CERT-In 180 days; PCI DSS
  and DPDP 1 year) while pinning the evidence of open incidents.

### FR-NOTIFY: notifications

- **FR-NOTIFY-1** Must e-mail admins about incidents at or above a per-tenant severity, and about
  breaches (to the CISO/DPO list).
- **FR-NOTIFY-2** Should support Slack, Teams, signed webhooks, Jira and ServiceNow.
- **FR-NOTIFY-3** Must escape attacker-controlled text for each channel's format. Must
  rate-limit and digest notifications so that an alert storm cannot flood recipients.

### FR-SEC: security of ALA itself

- **FR-SEC-1** Must keep secrets out of config files and the database. Secrets are given as
  references (`env:`, `file:`, `vault:`) and are redacted from ALA's own logs.
- **FR-SEC-2** Must derive per-tenant keys from one master key: AES-GCM for fields at rest, HMAC
  pseudonyms, Ed25519 signatures, and HMAC model signatures.
- **FR-SEC-3** Must require MFA for administrators and other powerful roles, lock accounts after repeated failures,
  rate-limit login and API calls, and use CSRF tokens with strict same-site cookies.
- **FR-SEC-4** Must guard outbound URLs against SSRF and refuse plaintext Kafka in production.
  When `encrypt_payloads` is on (the default), it must also encrypt bus payloads.
- **FR-SEC-5** Must verify model artifacts (SHA-256 and HMAC) before loading them. A tampered
  artifact must fail closed.
- **FR-SEC-6** Must run as non-root with a read-only root filesystem and no Linux capabilities in
  the shipped container and chart.
- **FR-SEC-7** Must take client addresses from `X-Forwarded-For` only when the request comes from
  a configured trusted proxy.

### FR-SCALE: horizontal scale-out

- **FR-SCALE-1** Must run ingest, detect and correlate as independently scalable workers over a
  Kafka-compatible bus, with PostgreSQL as the shared store.
- **FR-SCALE-2** Must produce the same detections and incidents as a single node, including
  across rebalances and worker crashes. Processing is at-least-once: counts may be inflated after
  a crash, but scores and incident membership are not.
- **FR-SCALE-3** Must fence stale partition owners so that two workers never both write a
  partition's state.
- **FR-SCALE-4** Must prevent two single-node engines from sharing one store (engine lease).

### FR-GUI: console

- **FR-GUI-1** Must let a user ask the orchestrator questions and see its live status, with or
  without an LLM. Answers use only data the user's role may read, and cite the records used.
- **FR-GUI-2** Must connect LLMs, SIEMs (send alerts and pull logs) and any API that accepts signed
  webhooks, without editing files. E-mail, chat and ticketing stay in the config file. Credentials are encrypted, can't be read back, and must be entered again
  when the address they are sent to changes.
- **FR-GUI-3** Must import new ATT&CK releases and create, check and dry-run new attack patterns
  against stored events before they go live.
- **FR-GUI-4** Must mask names and addresses for masked roles in every response, and end live
  streams when the session ends or the user's roles change.
- **FR-GUI-5** Must open with an overview of open incidents, alerts per day and the state of ALA itself, show only the
  pages the user's role includes, and work with a keyboard, on a phone and in light and dark mode.

### FR-CHG: suggested actions, snapshots and rollback

- **FR-CHG-1** Must never let the assistant change anything itself. A suggestion states the reason,
  evidence, pros, cons and exact change. Only the user who asked can apply it, after ticking the box.
- **FR-CHG-2** Must record the state before and after every change made through the console, sign
  the record and add it to the audit chain.
- **FR-CHG-3** Must be able to roll a change back. Rollback is refused if the record was altered, was
  already rolled back, or the object has changed since. A rollback is itself a recorded change.

### FR-CLI: clients

- **FR-CLI-1** Must provide a fast log shipper (Rust), an endpoint agent (Go) and a client library
  (Java) that use only the public API, with least-privilege tokens and verified TLS.
- **FR-CLI-2** Must not lose log lines read from files when ALA is unreachable or the client restarts.
  Delivery is at-least-once.

### Changed v1 requirements

| v1 item | Change |
|---|---|
| ATT&CK version | Updated to **ATT&CK v20.1** (bundled). Since v19, *Defense Evasion* is split: TA0005 is now **Stealth**, and the new **Defense Impairment** tactic is **TA0112**. The bundle records 149 revoked IDs; for example, T1070.001 now maps to T1685.005 and T1562.001 to T1685. Old tags in community Sigma rules are translated automatically. v20 also adds T1698 (*Indirect Prompt Injection*), which ALA flags in log fields. `ala mitre BUNDLE` imports newer releases. |
| Scoring | Noisy-or blend of rule, ML and external signals, with an asset-criticality boost. No model is active until an administrator approves it. A model alone raises an alert only when it is sure (classifier ≥ 0.5 or anomaly ≥ 0.9); otherwise its score is capped at 39, below the alert threshold of 40. The severity bands are: low < 40, medium 40–69, high 70–89, critical ≥ 90. |
| Write-back | Elastic indexes are monthly per tenant (`ala-alerts-<tenant>-<yyyy.mm>`). Wazuh syslog over TCP is newline-framed. |
| Health endpoint | `/api/v1/health` returns only `{"status":"ok"}`; it no longer reveals the version. |

## 3. Regulatory dates to watch

- **DPDP Rules 2025.** The breach-notification and security-safeguard duties (Rules 6–7) apply
  from about **May 2027**, 18 months after notification. ALA's DPDP pack models these duties
  already. Confirm the exact date against the gazette before relying on it.
- **CERT-In Directions 2022.** Report incidents within **6 hours**; keep ICT logs for
  **180 days** within India.

## 4. Traceability

The IDs below are the ones v1 uses and the code cites. Areas without a numbered ID in v1 are
listed by area.

| Requirement area | Implemented in (`src/ala/…`) | Verified by (`tests/…`) |
|---|---|---|
| Ingestion and checkpoints (FR-ING, incl. FR-ING-4) | `ingest/connectors.py`, `pipeline/engine.py` | `test_connectors.py`, `test_pipeline_e2e.py` |
| Normalisation to ECS (FR-NRM-1..3) | `parsers/*`, `schema/models.py` | `test_parsers.py`, `test_gen_parsers_fuzz.py`, `test_gen_time.py` |
| ATT&CK mapping and coverage (FR-MIT-1..3) | `mitre/*`, `rules/*.yml` | `test_sigma.py`, `test_api.py`, `test_gen_attack.py` |
| Detection: Sigma, ML, external signals (FR-DET, incl. FR-DET-5) | `detect/*`, `features/*` | `test_sigma.py`, `test_treeshap_ml.py`, `test_pipeline_e2e.py`, `test_gen_sigma_diff.py`, `test_gen_scoring.py`, `test_gen_e2e_seeds.py` |
| Explanations (FR-XAI-1, 3, 4, 5) | `explain/*` | `test_treeshap_ml.py`, `test_pipeline_e2e.py` |
| Correlation and incidents (FR-COR-1, 4, 5) | `correlate/*`, `graph/*` | `test_pipeline_e2e.py`, `test_graph_training_cli.py`, `test_distributed.py`, `test_gen_scoring.py` (kill chain), `test_gen_e2e_seeds.py` |
| Integrations and alert write-back (FR-INT-1, 3, 4) | `output/writers.py`, `notify/*`, `integrations/` | `test_notify_outputs.py`, `test_connectors.py` |
| Feedback and model lifecycle (FR-FBK, incl. FR-FBK-2) | `feedback/*` | `test_graph_training_cli.py`, `test_security.py` |
| Administration and RBAC (FR-ADM-1, 2), FR-ROLE-1..5 | `security/rbac.py`, `accounts.py`, `store/db.py`, `changes/*`, `api/*` | `test_roles.py`, `test_gen_api_matrix.py`, `test_api.py`, `test_security.py`, `test_postgres.py` |
| NFR-4/5/6 (performance, availability, scale) | `pipeline/*`, `store/db.py` | `test_pipeline_e2e.py` (slow), `test_distributed.py`, `test_postgres.py`, `test_gen_crypto_bus.py` (bus, partitioning) |
| NFR-8..11, 13 (secrets, privacy, integrity, models) | `security/*`, `feedback/registry.py` | `test_security.py`, `test_gen_security.py`, `test_gen_crypto_bus.py` |
| FR-LLM-1..5 | `llm/*` | `test_llm.py`, `test_gen_llm_guard.py` |
| FR-LLM-4, 6, 7 | `security/injection.py`, `assistant/policy.py`, `llm/guard.py` | `test_injection.py` |
| FR-ACC-1..6 | `accounts.py`, `security/vault.py`, `store/sealed.py`, `store/upgrade.py` | `test_accounts.py`, `test_roles.py`, `test_postgres.py` |
| FR-GATE-1..3 | `ingest/gate.py`, `ingest/connectors.py`, `output/alerts.py` | `test_gate.py`, `test_connectors.py` |
| FR-CLOUD-1..4 | `cloud/*`, `parsers/cloud*.py`, `parsers/saas.py`, `rules/cloud_all_vendors.yml` | `test_cloud.py`, `test_cloud_logs.py`, `test_cloud_console.py`, `test_conflicts.py` |
| FR-RULE-1..3 | `detect/sigma/*`, `rules/*.yml`, `mitre/*`, `api/content.py` | `test_rulepack.py`, `test_content.py`, `test_gen_sigma_diff.py` |
| FR-SIEM-1..5 | `siem/*`, `detect/sigma/convert.py`, `api/siem.py` | `test_siem.py`, `test_siem_rules.py`, `test_conflicts.py` |
| FR-PCAP-1..5 | `pcap/*`, `sim/pcapgen.py` | `test_pcap.py`, `test_gen_pcap.py` |
| FR-GRAPH-1..4 | `graph/*`, `ui/graph.js` | `test_graph_training_cli.py`, `test_api.py`, `test_ui.py` |
| FR-GRC-1..5 | `compliance/*`, `security/audit.py` | `test_compliance.py`, `test_distributed.py`, `test_postgres.py` |
| FR-NOTIFY-1..3 | `notify/*` | `test_notify_outputs.py`, `test_gen_security.py` (header injection, SSRF, rebinding) |
| FR-SEC-1..7 | `security/*`, `api/auth.py`, `pipeline/bus.py`, `Dockerfile`, `deploy/helm` | `test_security.py`, `test_distributed.py` |
| FR-SCALE-1..4 | `pipeline/bus.py`, `pipeline/distributed.py`, `pipeline/lease.py` | `test_distributed.py`, `test_postgres.py` |
| FR-GUI-1..5 | `api/console.py`, `integrations/*`, `assistant/*`, `detect/patterns.py`, `security/masking.py`, `ui/*` | `test_console.py`, `test_console_security.py`, `test_gen_api_matrix.py`, `test_ui.py`, browser walkthroughs |
| FR-CHG-1..3 | `changes/*`, `assistant/*` | `test_console.py`, `test_console_security.py` |
| FR-CLI-1, 2 | `clients/rust`, `clients/go`, `clients/java` | `test_clients_e2e.py`, and each client's own tests |

## 5. Known gaps against this addendum

- Clouds and SIEM content: tested against stand-in servers only, not on live accounts or a live SIEM. Signing in with a machine's
  own cloud identity (instance role, managed identity) is not supported. Correlations run in ALA only.
- Accounts: e-mail addresses are not verified, and there is no "forgot password" page; an administrator resets the
  account and passes on the temporary password. There is no command for changing the master key. A database from an
  earlier version may hold more than two administrators; they keep working until somebody gives them another role.

- NFR throughput: one process reaches about 1,500 events/s with rules only, or about 500 events/s
  with ML. Reaching 5,000 events/s per node relies on FR-SCALE and has not been benchmarked on a
  live Kafka cluster.
- Model release gates: the starter models trained on simulated data miss some gates. These are
  explanation agreement for the `dns_domain` and process classifiers, and the `auth_user` anomaly
  model. They are therefore *not* auto-approved; `ala models bootstrap --approve` is an explicit
  override for demos.
- The SIEM packs, Helm chart and Kafka transport are checked offline only (see [testing.md](testing.md)).
- A false-positive verdict on a detection closes the detection but does not yet lower its
  incident's score. In scale-out mode this needs the correlate tier to apply verdicts, so that
  its cached incidents stay authoritative. For now, analysts close the incident.
