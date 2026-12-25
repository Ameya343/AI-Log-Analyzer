# ALA: AI Log Analyzer

ALA is an explainable, MITRE ATT&CK-aware analysis engine for logs, network traffic and IDS alerts.
It reads from Splunk, Wazuh, Elastic/OpenSearch, nine cloud vendors and services, syslog, files, Kafka and
packet captures. It detects attacks with Sigma rules plus ML models. Related detections are joined into incidents
across hosts. Every score comes with an explanation (rule evidence and SHAP feature
contributions). The resulting alerts are written back to your SIEM, where ALA can also create the
dashboards and alert rules for them. Admins are notified by e-mail, Slack, Teams, webhooks or tickets.

It is built for SOC analysts, and it is meant to be used by them, by the platform team that runs
it, and by the auditors who check it. ALA is free and open source under the [MIT licence](LICENSE), with every
feature included:

| Who | What ALA gives them |
|---|---|
| SOC analyst | Ranked incidents with an ATT&CK kill-chain view and plain-language reasons. It also gives an environment graph (hosts, users, networks, IDS sensors, clouds), Wireshark pivots and an optional AI assistant for summaries and questions. |
| SOC lead / admin | Ready-made roles from SOC L1 to incident responder, custom roles, at most two administrators, two-factor sign-in, suppressions, feedback that retrains models behind release gates, and source-health monitoring. |
| Auditor / GRC | Signed reports for ISO 27001:2022, SOC 2, PCI DSS 4.0.1, India's DPDP Act 2023 and CERT-In 2022. They come with a verifiable hash-chained audit trail, breach clocks and retention rules. |
| Platform team | Single-node install or horizontal scale-out on Kafka + PostgreSQL. It comes with Docker Compose files and a Helm chart. |

## Watch the tutorial (3:55)

[![Watch the ALA tutorial: an incident in the console](docs/ala-tutorial.jpg)](docs/ala-tutorial.mp4)

Select the picture to open the video. It has narration and captions, and shows how to use the console and what it
looks like after an attack. The attack was made on purpose, on a made-up streaming site in an isolated lab. For the
film, a new ALA read the logs recorded there, with only the rules it ships with. Two-factor sign-in, which the senior
roles need, was switched off.

| From | Chapter | From | Chapter |
|---|---|---|---|
| 0:19 | Sign in | 2:45 | Orchestrator |
| 0:28 | Overview and menu | 2:56 | ATT&CK coverage |
| 1:08 | Detections | 3:06 | SIEM dashboards |
| 1:31 | The incident | 3:16 | Compliance report |
| 2:16 | Your verdict | 3:34 | Change history |
| 2:25 | AI summary | | |

## Download and install

Get the files from the [release page](https://github.com/Ameya343/AI-Log-Analyzer/releases/latest). You need no Python,
no account and no licence key.

| Your system | Take | Then |
|---|---|---|
| Windows 11 | `ALA-Setup-1.0.1.exe` | [open it](docs/install.md#windows); no administrator rights needed |
| Ubuntu 22.04+, Debian 12+ | `ala_1.0.1_amd64.deb` | [install it with `apt`](docs/install.md#ubuntu-and-debian) |
| Red Hat, AlmaLinux, Rocky, Oracle Linux 9+ | `ala-1.0.1-1.x86_64.rpm` | [install it with `dnf`](docs/install.md#red-hat-almalinux-rocky-and-oracle-linux) |
| Another Linux, or no administrator rights | `ala-1.0.1-linux-x86_64.tar.gz` | [unpack and start it](docs/install.md#any-linux-without-administrator-rights) |
| Docker | the source | [build and start the container](docs/install.md#docker) |
| A company server | the `.deb` or `.rpm`, or Docker | [service, HTTPS, PostgreSQL, backups](docs/install.md#company-server) |

### Windows

Download `ALA-Setup-1.0.1.exe`, open it, and leave **Start ALA now** ticked. A window shows a setup code. Windows may
warn you first, because the file is not code-signed yet: choose **More info**, then **Run anyway**.

### Linux

Ubuntu and Debian:

```bash
VERSION=1.0.1
FROM=https://github.com/Ameya343/AI-Log-Analyzer/releases/download/v$VERSION
curl -fLO "$FROM/ala_${VERSION}_amd64.deb"
curl -fLO "$FROM/SHA256SUMS-linux.txt"
sha256sum --check --ignore-missing SHA256SUMS-linux.txt &&
  sudo apt install "./ala_${VERSION}_amd64.deb"
```

Red Hat, AlmaLinux, Rocky and Oracle Linux:

```bash
VERSION=1.0.1
FROM=https://github.com/Ameya343/AI-Log-Analyzer/releases/download/v$VERSION
curl -fLO "$FROM/ala-${VERSION}-1.x86_64.rpm"
curl -fLO "$FROM/SHA256SUMS-linux.txt"
sha256sum --check --ignore-missing SHA256SUMS-linux.txt &&
  sudo dnf install "./ala-${VERSION}-1.x86_64.rpm"
```

It installs only if `sha256sum` answers `OK`, which means that the file arrived complete. Then, on all of them, start ALA
and ask for the setup code:

```bash
sudo systemctl enable --now ala
sudo ala user setup-code
```

### Docker

You need Docker with the Compose plugin, and Git. There is no finished image to pull yet, so Docker builds it on your
computer, which takes a few minutes. On Windows, use Git Bash.

```bash
git clone --branch v1.0.1 https://github.com/Ameya343/AI-Log-Analyzer.git
cd AI-Log-Analyzer
docker build -t ala:1.0.1 .
mkdir -p deploy/secrets
docker run --rm ala:1.0.1 keygen > deploy/secrets/ala_master_key
chmod 700 deploy/secrets && chmod 644 deploy/secrets/ala_master_key
cp deploy/ala.small.yaml deploy/ala.yaml
docker compose -f deploy/docker-compose.yml up -d --wait
docker compose -f deploy/docker-compose.yml exec ala ala user setup-code
```

The last command shows the setup code.

### Company server

Install the `.deb` or `.rpm` as above. ALA then runs as a system service with its own user, without root rights, and
starts at every boot. The server needs no internet connection.

| What | Where |
|---|---|
| Settings | `/etc/ala/ala.yaml`, then `sudo systemctl restart ala` |
| Master key | `/etc/ala/ala.env`. Keep a copy in a safe place: without it, nobody can read the data |
| Data | `/var/lib/ala` |
| Messages | `journalctl -u ala` |

ALA answers on the server itself only, until you set up HTTPS. The guide has ready settings for
[HTTPS with nginx](docs/install.md#https-so-that-others-can-open-the-console),
[PostgreSQL](docs/install.md#postgresql-instead-of-sqlite), [backups](docs/install.md#back-up) and
[updates](docs/install.md#update). For several servers with Kafka, or Kubernetes, see
[docs/operations.md](docs/operations.md).

### First sign-in

1. Open http://127.0.0.1:8443 on the same computer, choose **First administrator**, and enter the setup code with a
   username, an e-mail address and a password.
2. Sign in. The first time, an administrator scans a QR code with Google Authenticator (or another
   authenticator app) to set up two-factor sign-in.
3. Connect your logs under **Integrations**.
4. Add your colleagues under **Users**. Choose a role for each, such as *SOC Analyst L1*. ALA shows a
   temporary password once; at the first sign-in they replace it with their own.

Only administrators create users and roles, and an organisation has at most two administrators. Compare the
built-in roles, or make your own, under **Roles**. On a server shared by several organisations, the separate
`platform_admin` role creates organisations. Accounts can also be created from the command line with
`ala user create`.

Until you have set up HTTPS, use Chrome, Edge or Firefox. ALA's cookies are marked `Secure`, and Safari
doesn't accept those over HTTP, even from your own machine.

## Run from the source

For developers, and for a quick look with simulated attacks. It takes about five minutes and needs Git, Python 3.11 or
newer, and no SIEM.

```bash
git clone https://github.com/Ameya343/AI-Log-Analyzer.git
cd AI-Log-Analyzer
python -m venv .venv
. .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -e .                  # add [shap,postgres,kafka,cloud] as needed; [ml] adds optional LightGBM

# Simulate a small organisation with seeded attacks, train starter models, analyse a pcap too
ala --data-dir demo-data --dev demo --train --pcap

# Open the console. The terminal shows the address and a one-time setup code.
ala --data-dir demo-data --dev serve
```

Use the same `--data-dir` in every step, or the console opens on empty data. Then go on with the
[first sign-in](#first-sign-in).

`--dev` generates a local master key in the data directory and relaxes production checks.
Never use it in production. Production needs `ALA_MASTER_KEY` (create one with `ala keygen`) and a
config file. Start from [deploy/ala.example.yaml](deploy/ala.example.yaml).

## What is in the box

| Area | Highlights |
|---|---|
| Sources | Windows (Security, Sysmon, PowerShell; XML/JSON/Winlogbeat), Linux (auth, auditd, syslog), DNS servers, firewalls, Zeek, Suricata, Snort, Wazuh alerts, FortiGate, Cisco ASA/IOS, ESXi, web servers, and applications that write JSON lines. It also reads ECS/Elastic, Splunk results, CEF and pcap/pcapng. |
| Clouds | Connections to AWS, Azure/Entra ID/Microsoft 365, Google Cloud, Google Workspace, Oracle Cloud, Alibaba Cloud, IBM Cloud, Okta and GitHub, all at once. Audit, sign-in, network, web, storage and security-finding logs. One set of rules covers all vendors, and an attack that crosses clouds becomes one incident. See [docs/cloud.md](docs/cloud.md). |
| Detection | 3,621 Sigma rules (319 of ALA's own, 3,302 from SigmaHQ) and 32 correlations, mapped to ATT&CK v20.1. They cover 612 of its 706 techniques and sub-techniques; for the other 94, which leave little or nothing in your logs, ALA shows MITRE's guidance. Added to that are gradient-boosted tree classifiers (scikit-learn; LightGBM optional), IsolationForest anomaly models per entity family, and the alerts of Wazuh, Suricata, Snort and the cloud vendors as external signals. Scores are noisy-or blended with an asset-criticality boost. |
| Explanation | Matched rule fields, exact TreeSHAP contributions in plain language, the kill-chain stage order and the evidence events. Each explanation is signed with Ed25519. |
| Correlation | Joins events by user, host and IP within a time window. It also covers cross-host lateral movement, kill-chain ordering and hub/fan-out handling. |
| Network | A built-in pcap decoder that detects ARP spoofing, DNS spoofing, cleartext logins, tunnelling and TLS without SNI. Live capture uses tshark/dumpcap. Wireshark colouring rules and display-filter pivots come with it. |
| Graph | An environment graph with risk propagation, attack paths to critical assets and novel-relationship detection. Every node is labelled alerted / at-risk / novel / baseline. |
| Console | One web GUI connected to the running orchestrator. Ask it questions, connect LLMs, SIEMs and webhooks, and add new attack patterns without a restart. Suggested actions come with their reason, pros and cons and need a confirmation. Every change is snapshotted, signed and can be rolled back. See [docs/console.md](docs/console.md). |
| Clients | A fast Rust log shipper, a Go endpoint agent and a Java SDK for SIEM integrations, in [clients/](clients/README.md). |
| AI assistant | Optional and advisory only. It runs a local model (Ollama, llama.cpp, LM Studio, vLLM) or Claude / an OpenAI-compatible API. `ala llm recommend` picks the best model your hardware can run. Remote models are refused unless an admin opts in. |
| SIEM dashboards | ALA creates 5 dashboards, 3 alerts and, if you want, detection rules inside Splunk, Elastic, OpenSearch and Wazuh, with preview, snapshot and rollback. See [docs/siem.md](docs/siem.md). |
| Write-back | Splunk HEC, Elastic/OpenSearch bulk writes, Wazuh syslog, webhooks and files. The Splunk app, Wazuh decoders/rules, index templates/ILM and Kibana objects are in [integrations/](integrations/). |
| Notifications | E-mail (SMTP/STARTTLS), Slack, Teams, Jira, ServiceNow and signed webhooks, with severity routing, rate limits and digests. Breach notices go to the CISO/DPO with regulatory clocks. |
| Compliance | Framework packs with automated checks, signed auditor reports, an auditor role, breach workflow tasks, and retention floors set by each framework. |
| Accounts | Only administrators, at most two, create users and roles. 12 built-in roles for people, and custom roles made from 28 privileges plus rules, such as the highest severity a role may close. New users get a temporary password. Usernames, e-mail addresses and password hashes are encrypted with keys protected by post-quantum cryptography (ML-KEM-1024 with X25519); passwords themselves are never stored. |
| Security of ALA itself | See [docs/security.md](docs/security.md). It covers secrets by reference, per-tenant keys, field encryption, pseudonymisation, MFA, lockout, rate limits, SSRF guards, prompt-injection hardening, a logs-only gate for everything fetched from other systems, signed models, a tamper-evident audit log and a non-root read-only container. |
| Installers | One PyInstaller spec builds compiled-bytecode binaries for Windows (`.exe` + Inno Setup), macOS (`.app`/`.dmg`) and Linux (`.deb`, `.rpm`, `.tar.gz`), plus the Docker image. See [packaging/README.md](packaging/README.md). |

## Command line

```text
ala serve [--with-connectors]        REST API + analyst UI (single node runs connectors in-process)
ala worker --role ingest|detect|correlate   scale-out workers (need bus.type: kafka)
ala bus create-topics                create Kafka topics for scale-out
ala replay FILE... --source-type T   run log files through the pipeline
ala demo [--train] [--pcap]          simulated organisation with seeded attacks
ala keygen | tenant create | token create
ala user create|list|roles|reset|disable|enable|setup-code
ala models list|bootstrap|approve|rollback
ala pcap analyze|interfaces|capture
ala llm recommend|benchmark|status
ala rules validate|convert --target splunk|eql|esql|opensearch|wazuh
ala rules import-sigma RELEASE.zip   load a newer SigmaHQ release
ala mitre BUNDLE                     import a newer ATT&CK STIX bundle
ala compliance report|verify|frameworks
ala audit verify
```

The REST API is under `/api/v1`. Interactive API docs are at `/api/docs`, and the OpenAPI document is at
`/api/openapi.json`.

## Documentation

| Document | For |
|---|---|
| [docs/install.md](docs/install.md) | Download and install on Windows, Linux, Docker and company servers; update, back up, uninstall |
| [docs/architecture.md](docs/architecture.md) | The pipeline, data model, scale-out design and failure semantics |
| [docs/operations.md](docs/operations.md) | Configure, deploy (Docker, Compose, Helm), scale, back up and upgrade |
| [docs/console.md](docs/console.md) | Users and roles, asking the orchestrator, integrations, attack patterns, change history and rollback |
| [docs/cloud.md](docs/cloud.md) | Connecting clouds and cloud services, and how their logs are analysed |
| [docs/siem.md](docs/siem.md) | Creating dashboards, alerts and rules in Splunk, Elastic, OpenSearch and Wazuh |
| [clients/README.md](clients/README.md) | The Rust, Go and Java clients |
| [docs/ala-tutorial.mp4](docs/ala-tutorial.mp4) | Video: how to use the console, and what it shows after an attack |
| [docs/analyst-guide.md](docs/analyst-guide.md) | Daily SOC workflow in the UI |
| [docs/llm.md](docs/llm.md) | Choosing a local model or an API, and what the assistant can and cannot do |
| [docs/compliance.md](docs/compliance.md) | Auditor and GRC features, frameworks, breach clocks and retention |
| [docs/security.md](docs/security.md) | Threat model and security controls of ALA itself |
| [docs/licensing.md](docs/licensing.md) | What the MIT licence allows, and the terms of the parts made by others |
| [packaging/README.md](packaging/README.md) | Building the Windows/macOS/Linux installers and the Docker image |
| [docs/testing.md](docs/testing.md) | How to run the tests, what they cover, and current results |
| [docs/ml-eval.md](docs/ml-eval.md) | How accurate the ML models are on simulated attacks, known and unknown |
| [docs/SRS-v2-addendum.md](docs/SRS-v2-addendum.md) | Decisions on the SRS open questions, new requirements and a traceability matrix |
| [integrations/README.md](integrations/README.md) | Installing the Splunk, Wazuh, Elastic, OpenSearch and Wireshark packs |

## Honest limits

- **Throughput:** one process handles about 1,500 events/s with rules only, or about 500 events/s
  with ML scoring, on a laptop-class CPU. Reaching the SRS target of 5,000 events/s per node needs
  the scale-out mode (several detect workers on Kafka).
- **Models:** the starter models are trained on simulated data. Retrain them on your own
  environment (analyst feedback feeds `ala models`) before you trust an alert that only a model raised. No
  model is active until an administrator approves it, and weak signals of a model alone never raise an alert.
- **Live integrations:** the cloud connections, the SIEM dashboards and packs, Kafka bus and Helm chart are written to
  each product's documentation and checked against stand-ins, not on live systems. See
  [docs/testing.md](docs/testing.md) for exactly what was and was not run against live systems.
- **Installers:** the Windows installer was tested on Windows 11, the Linux packages on Ubuntu 22.04 and AlmaLinux 9
  (under WSL), and the Docker image on Ubuntu. The macOS build script has not been run (no Mac). No file is code-signed
  yet. See [packaging/README.md](packaging/README.md).

## Contributing

Bug reports, ideas, detection rules and pull requests are welcome. Add a test for what you change, and run the tests
before you send it; [docs/testing.md](docs/testing.md) shows how. Never put real logs, keys or passwords into an
issue or a test. What you contribute is published under the MIT licence too.

## Licence

ALA is released under the [MIT licence](LICENSE): use it, change it, share it and even sell it, as long as the
copyright notice and the licence text stay with it. It comes without any warranty. There is no paid edition and no
licence key.

Two bundled parts keep their own terms (details in [docs/licensing.md](docs/licensing.md)):

- **MITRE ATT&CK data:** © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of
  The MITRE Corporation.
- **Community rules in `src/ala/data/sigma`:** from [SigmaHQ](https://github.com/SigmaHQ/sigma), under the Detection
  Rule License 1.1; alerts name their authors. The rules in `src/ala/rules` are ALA's own and use the Sigma format.
