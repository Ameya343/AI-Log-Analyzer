# Operations guide

This guide is for the team that installs and runs ALA.

## 1. Configuration

ALA reads one YAML file (`--config`, or `$ALA_CONFIG`). Start from
[../deploy/ala.example.yaml](../deploy/ala.example.yaml); every option is commented there.

Any setting can be overridden from the environment, using `ALA__SECTION__KEY` with double
underscores. Examples:

- `ALA__STORE__URL`
- `ALA__BUS__TYPE=kafka`
- `ALA__PIPELINE__DETECT_PARTITIONS=12`

**Secrets are references, never values:**

| Reference | Resolves from |
|---|---|
| `env:NAME` | an environment variable |
| `file:/run/secrets/x` | a mounted file (Docker or Kubernetes secrets) |
| `vault:mount/path#field` | HashiCorp Vault (`VAULT_ADDR` + `VAULT_TOKEN`) |

Resolved secrets are redacted from ALA's own logs.

**The master key** (`security.master_key`, default `env:ALA_MASTER_KEY`) derives every tenant's
encryption, pseudonym, signing and model keys. Create one with `ala keygen`, store it in your
secret manager, and **back it up**. Without it, encrypted fields, signatures and model artifacts
cannot be verified or read, and **nobody can sign in**, because the accounts are encrypted too. The key and the
database belong together: ALA refuses to start on a database whose accounts were encrypted with another key.

**Accounts.** Only administrators create users and roles, and an organisation has at most two administrators. That
number is fixed. These settings can be changed:

| Setting | Default | Effect |
|---|---|---|
| `security.require_mfa_roles` | `platform_admin`, `admin`, `incident_responder`, `soc_l3`, `detection_engineer`, `soc_manager` | Built-in roles that need two-factor sign-in. Custom roles have their own setting |
| `security.temp_password_days` | `7` | How long a temporary password works |
| `security.max_custom_roles` | `50` | Custom roles per organisation |
| `security.signup` | `off` | `off`: administrators create every account. `approval`: people can also ask for one on the sign-in page, and an administrator decides |
| `security.signup_rate_per_hour` | `10` | Requests per client address |
| `security.max_pending_signups` | `100` | Waiting requests per organisation; more are dropped and audited |
| `security.signup_expire_days` | `14` | Undecided requests are deleted after this |

**Integrations made in the console** (LLMs, SIEMs, webhooks) are stored in the database, not in this
file, with their credentials encrypted. They work alongside `outputs:` and `connectors:` from the
file. Pull connectors run in whichever process runs connectors (`ala serve --with-connectors`, or an
ingest worker) and pick up changes within 30 seconds. Three settings limit what organisations can do:

| Setting | Default | Effect |
|---|---|---|
| `integrations.allow_private_targets` | allowed in single mode, refused in multi-tenant mode | Whether integrations may use private addresses |
| `llm.tenants_may_use_remote` | `true` | Whether an organisation may connect a remote LLM |
| `assistant.suggestion_ttl_hours` | `24` | How long a suggested action can be applied |

## 2. Install options

[install.md](install.md) shows how to download and install ALA on Windows, Linux, Docker and a company server, with HTTPS
and PostgreSQL. This chapter adds what you need for the source, for several servers and for Kubernetes.

### a) Python (VM, laptop, lab)

```bash
git clone --branch v1.0.1 https://github.com/Ameya343/AI-Log-Analyzer.git && cd AI-Log-Analyzer
python3 -m venv .venv && . .venv/bin/activate        # Python 3.11 or newer
pip install ".[postgres,cloud]"                      # ALA is not on PyPI; ".[all]" also adds LightGBM
export ALA_MASTER_KEY="$(ala keygen)"
ala --config /etc/ala/ala.yaml tenant create acme --name "Acme Corp"
ala --config /etc/ala/ala.yaml serve --with-connectors
```

The terminal shows a setup code. Enter it on the sign-in page to create the first administrator, in the
`default_tenant` organisation. In multi-tenant mode that account is also `platform_admin`. To create
accounts from the command line instead, before anyone opens the page:

```bash
ALA_PW=... ala --config /etc/ala/ala.yaml user create --username alice --roles admin --tenant acme --email soc@acme.example --password-env ALA_PW
ala --config /etc/ala/ala.yaml user create --username bob --roles soc_l1 --tenant acme --temporary     # prints a temporary password
```

`ala user roles` lists the roles, and `ala user list`, `reset`, `disable` and `enable` do the rest. If both
administrators have lost their password or phone, run `ala user reset --username alice --two-factor` on the server.

Roles that need two-factor sign-in set it up at the first login. For `pcap capture`, install
Wireshark/tshark and give the ALA user capture rights on dumpcap only, not root.

### b) Docker (single node)

```bash
docker build -t ala:1.0.1 .
mkdir -p deploy/secrets && docker run --rm ala:1.0.1 keygen > deploy/secrets/ala_master_key
chmod 700 deploy/secrets && chmod 644 deploy/secrets/ala_master_key     # ALA's user in the container must read the file
cp deploy/ala.small.yaml deploy/ala.yaml            # starts as it is; ala.example.yaml explains every setting
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml exec ala ala user setup-code   # then open the console
```

If something in the configuration is wrong, ALA stops with one line that names the setting. `docker compose logs ala`
shows it.

The container runs as uid 10001 with a read-only root filesystem, no capabilities and
`no-new-privileges`. It publishes on `127.0.0.1:8443` only, so put a TLS reverse proxy in front
or set `api.tls_cert` / `api.tls_key`.

Optional profiles:

- `--profile llm` adds a local Ollama container. You still pull a model into it yourself; that
  is several GB.
- `--profile mail` adds Mailpit, a test inbox on `:8025`, for trying e-mail alerts.

### c) Docker Compose scale-out rehearsal

[../deploy/docker-compose.scale.yml](../deploy/docker-compose.scale.yml) runs PostgreSQL,
Redpanda (Kafka API), a topic-creation job, the API, and the ingest, detect (3 replicas) and
correlate workers on one host. Its bus is PLAINTEXT on the private Docker network only. Bus
payloads are still AES-GCM encrypted.

### d) Kubernetes (Helm)

```bash
kubectl create secret generic ala-secrets --from-file=master-key=./master_key \
    --from-literal=pg-password=... --from-literal=smtp-password=...
helm install ala deploy/helm/ala -f my-values.yaml
```

- **Single mode** (default): one API pod running `serve --with-connectors`, with a PVC for SQLite
  and the alert spool. The PVC uses the `Recreate` strategy, so two pods never share it.
- **Scale-out** (`scaleOut.enabled: true`): API, ingest, detect and correlate Deployments. The
  API and detect tiers get HPAs, and there are PDBs and a NetworkPolicy. A pre-install Job
  creates the Kafka topics.
  - The chart refuses to render without `config.store.url` (PostgreSQL) and
    `config.bus.bootstrap_servers`.
  - Reference secrets as `file:/run/secrets/ala/<key>`.
- **Clouds need a way out.** The NetworkPolicy allows only `10.0.0.0/8` by default. For cloud connections, add the
  vendors' addresses on port 443 under `networkPolicy.egressTo`. They change often, so many teams allow
  `0.0.0.0/0` on port 443 for the ingest pods only, or send them through an egress proxy that filters by name.

## 3. Sizing and scaling

| Setup | Rough capacity | Notes |
|---|---|---|
| Single process, rules only | ~1,500 events/s | Laptop-class CPU, SQLite |
| Single process, rules + ML | ~500 events/s | Scoring and TreeSHAP dominate |
| Scale-out | Roughly linear in detect workers | Up to `pipeline.detect_partitions` workers; not yet benchmarked on a live cluster |

Rules for scaling out:

- Choose `pipeline.detect_partitions` up front (12–48 is typical). It caps how many detect
  workers do useful work. Changing it later moves entities to different partitions, so their
  windows and baselines start again; do it during a quiet period.
- Scale correlate workers up to `bus.candidate_partitions`. Each tenant is handled by exactly one
  correlate worker at a time.
- Spikes queue in Kafka. Watch the lag of the `ala-detect` and `ala-correlate` consumer groups
  with your Kafka tooling (`kafka-consumer-groups.sh --describe`, `rpk group describe`, or a
  KEDA/Prometheus exporter), and scale detect workers on it.
- Behind a load balancer or ingress, set `api.trusted_proxies` to the proxy addresses. Otherwise
  every client shares the proxy's IP for rate limiting and in the audit log. In-process rate
  limits are per replica, so with several API replicas also rate-limit at the ingress.

## 4. Data, retention and backups

- **Retention.** Per tenant, retention never drops below what the enabled frameworks require:
  CERT-In 180 days, PCI DSS 12 months, DPDP 1 year. Evidence of open or recent incidents is
  pinned. Keep the SIEM-side retention for ALA's alert indexes at 400 days; the packs already set
  this.
- **Backups.**
  - SQLite: use `sqlite3 var/ala.db ".backup /backups/ala-$(date +%F).db"` (safe while running).
  - PostgreSQL: use `pg_dump`.
  - Also back up the master key, separately, and the config.
  - Model artifacts live in the database (`model_blobs`), so a database backup includes them.
  - Backups hold accounts in encrypted form. Keep the master key somewhere else: whoever has both can read
    everything.
- **Restore check.** After a restore, run `ala audit verify` and
  `ala compliance verify <report-id>` on a recent report. Both must report the chain or report as
  valid.

## 5. Upgrades

- On start, ALA creates missing tables and indexes (for example the audit-chain unique index
  added in 1.0). New fields on detections and incidents live in their JSON documents, so no column
  migration is needed for 1.0.x.
- **Upgrading from a version without encrypted accounts** rewrites login data once, at the first start. ALA
  copies every account into the encrypted table, reads each copy back, and only then drops the old `users`
  table. Several processes may start at the same time, and an interrupted upgrade continues at the next start.
  - **Back up first; this step is one-way.** An older ALA version cannot read the upgraded database.
  - **Backups made before the upgrade still contain plain names and e-mail addresses.** Delete or encrypt them
    once the new version works.
  - Usernames are no longer case-sensitive. If two old accounts differ only in upper and lower case, both keep
    working; the later one needs its exact spelling.
  - It needs `cryptography` 50 or later, which `pip install` brings along.
- **From a version without community rules:** ALA now has 3,621 rules and starts with all of
  them. Expect new alerts in the first days. Look at **Detection rules**, sort out what is normal in your environment,
  and switch single rules off. To start without the community rules, set `pipeline.rule_packs: []`.
  The upgrade also installs `google-re2`, which has ready-made packages for Linux, macOS and Windows.
- Single node: stop, upgrade, start. When ALA is stopped properly, it saves its detection state and the next start
  takes over at once. After a crash, the engine lease (60 s) makes the next start wait until the old one has expired,
  so two never run side by side.
- **From 1.0.0:** its server ended without saving that state when systemd, Docker or Kubernetes stopped it, and an open
  console page delayed the stop. 1.0.1 fixes both. The first start after 1.0.0 may still take a minute.
- Scale-out: upgrade correlate, then detect, then ingest, then API. Detect workers snapshot state
  on shutdown and restore it on assignment, so a rolling restart loses nothing.
- After upgrading ATT&CK (`ala mitre enterprise-attack.json`), the coverage view and rule tags
  update. Revoked technique IDs are translated automatically.

Housekeeping runs automatically in `serve`, `worker --role ingest` and `worker --role correlate`:

- spool replay and e-mail digests, in each process;
- breach reminders and the daily retention purge, in one process per data store, chosen by a
  lease.

Alerts that could not be delivered sit in `<data_dir>/spool/<output>.ndjson` until the
destination is back. Lines that cannot be parsed after a crash are moved to `<output>.corrupt`
for inspection.

### Web logs behind a load balancer

ALA's web rules count per visitor address: refused sign-ins, refused administration pages, missing pages. Behind a load
balancer, reverse proxy or CDN, the web server sees only the proxy's address, and all visitors look like one. Let the
web server write the real address into its log: `real_ip_header` and `set_real_ip_from` in nginx, `mod_remoteip` in
Apache. Trust the header only from your own proxy, because anyone can send it.

## 6. Monitoring

| What | Where |
|---|---|
| Liveness / readiness | `GET /api/v1/health` → `{"status":"ok"}` |
| Prometheus metrics | `GET /api/v1/metrics` (token with the role `monitoring`) |
| Source health (silent or stalled sources) | UI → Log sources, or `GET /api/v1/health/sources` |
| Content refused because it is not a log | UI → Log sources, *Refused: not logs* |
| Requests for an account (if switched on) | UI → Users, or `GET /api/v1/signups` |
| Endpoint agents (late or silent) | UI → Integrations, or `GET /api/v1/agents` |
| Audit-chain integrity | `ala audit verify --tenant <id>`, or UI → Compliance |
| LLM status | `ala llm status` |

### Endpoint agents and shippers

Install [ala-agent](../clients/go/ala-agent/README.md) on endpoints, and
[ala-fastpath](../clients/rust/ala-fastpath/README.md) where Linux log volume is high. Create one token
per machine with only the `ingest` role, so that a stolen token cannot read anything and can be revoked
on its own:

```bash
ala token create --name web-01 --roles ingest --days 365
```

If you write your own shipper, send raw lines to `POST /api/v1/ingest/<type>` as a **JSON array** of
strings, not as plain text. A plain-text body whose first line starts with `[`, as Apache error logs
do, is read as JSON and refused.

## 7. Model lifecycle

```bash
ala models bootstrap                 # train starter models (simulated data); approval stays pending
ala models list                      # shows gate results: recall, false-positive rate, explanation agreement
ala models approve <id> --reason "..."   # required when a gate fails; recorded in the audit log
ala models rollback <id>
```

Analyst verdicts (true positive, false positive, benign) feed retraining. A model is promoted only
if it passes the release gates (recall ≥ 0.90, false-positive rate ≤ 0.01, explanation agreement
≥ 0.90) or an admin overrides with a reason.
