# Architecture

## Pipeline

Every event passes through the same three stages, whether ALA runs as one process or as many
workers.

```
 sources ──► A. normalise & enrich ──► B. detect (partitioned) ──► C. correlate ──► store, graph, outputs, notify
             parsers → ECS              Sigma rules                  per tenant
             enrichment (assets,        ML anomaly + classifier      dedupe, join by user/host/IP
             identity, GeoIP, TI)       external IDS alerts          kill-chain order, incidents
             routing key rk             TreeSHAP explanations        signatures
```

**Stage A: normalise.**
- **Parsing:** each source type has a parser (`src/ala/parsers`) that produces ECS-style events.
  Event IDs are deterministic, so a replayed batch is harmless.
- **Application logs:** any text log can be sent as source type `generic`. If a line is one JSON object, its own time
  counts, its fields can be used in your own rules, and the address, user and computer are taken from common names
  (`client_ip`, `remote_addr`, `ip`, `user`, `username`, `email`, `hostname`). A field called `host` is not used: in a web
  application it is whatever the client asked for.
- **Repeated lines:** identical lines of the same second are stored once, but the rules count each of them. Otherwise ten
  failed sign-ins in one second would look like one.
- **Enrichment:** adds asset criticality, identity (privileged and service accounts), GeoIP,
  threat-intel hits, VPN ranges and business hours.
- **Stateless checks:** IDS/IPS alerts become rule hits, and prompt-injection text in fields is
  flagged.
- **Routing:** each item gets a routing key `rk`, the entity whose behaviour the ML family models
  (user, host, source IP, domain, cloud principal).

**Stage B: detect.**
- **Partitioning:** state is partitioned by `partition_for(rk, N)` (a blake2b hash), so one
  partition sees all events for an entity.
- **Sigma:** rules run first. Their stateful parts (counts, distinct values in a window) live in
  the partition state.
- **ML:** each entity family has a feature extractor, an IsolationForest anomaly model and a
  gradient-boosted tree classifier (scikit-learn by default; LightGBM optional).
- **Explanations:** TreeSHAP gives exact per-feature contributions. They are turned into
  sentences such as "203.0.113.50 tried 8 different accounts in 5 minutes". The value of a feature chooses the
  sentence, not its effect on the score, so the sentence is true either way. Repeated hits on one entity are
  explained again only when the model is surer or a behaviour rule has just counted enough.

**Stage C: correlate**, per tenant.
- **Candidates:** stage-B candidates are de-duplicated into detections, keyed by entity plus
  technique (`dedupe_key`) within `dedupe_window_minutes`. The strongest rule gives a detection its title and its
  first reason.
- **Incidents:** detections that share a user, host or IP within `incident_window_hours` are
  joined into incidents. An incident is named after its highest-scoring detection or, if several score the same, the
  latest of them.
- **Fan-out:** generic accounts (`administrator`, `system`) and hub hosts do not join unrelated
  activity.
- **Scoring:** the incident score adds kill-chain progress (ordered stages count more) and asset
  criticality to the blended detection scores.
- **Signing:** every alert and explanation is signed with the tenant's Ed25519 key.

**The graph.** Sign-ins, network connections, name lookups, processes and cloud actions are recorded as they arrive.
Web requests are not, because a busy site would drown everything else. They are looked up in the stored events when
somebody opens a graph, and only for addresses with an alert.

**Scoring.** A detection's score is a noisy-or blend of rule severity, ML probability and external
alert severity. No model is active until an administrator approves it. A model alone raises an alert only when
it is sure (classifier ≥ 0.5 or anomaly ≥ 0.9). Otherwise its score is capped at 39, below the alert threshold of
40, and can only support an incident that is already open. The severity bands are: low < 40, medium 40–69,
high 70–89, critical ≥ 90.

## Data model

| Store table | Holds |
|---|---|
| `events` | Normalised events, with sizes clipped to the column limits. The original line is stored encrypted next to them |
| `detections` / `incidents` | Scored findings, explanations, signatures and analyst verdicts |
| `entities` / `edges` | The environment graph |
| `audit_log` | Hash-chained audit entries per tenant. A unique `(chain, prev_hash)` index stops forks. |
| `models` / `model_blobs` | Model registry with signed artifacts, so every node can load approved models |
| `kv` | Checkpoints, detect-state snapshots, leases and partition ownership |
| `users`, `tokens`, `tenants`, `reports`, `breaches`, … | Administration and GRC |

The default store is SQLite (WAL mode) for a single node and PostgreSQL for scale-out. Writes that
can race (upserts, the audit chain, checkpoints) retry on conflict.

## Deployment shapes

### Single node

One process runs `ala serve --with-connectors`. It holds the API, the UI, the connectors and the
three stages, with stage B split into `pipeline.detect_partitions` in-process partitions.

- **Checkpoints:** a checkpointer writes the graph every 10 s and a detect-state snapshot every
  300 s. On restart, state is restored from the latest snapshot.
- **Engine lease:** a lease in the store (`_engine/engine-lease`, TTL 60 s, renewed every 20 s)
  stops a second engine from using the same database. A restarted pod waits up to 75 s for its
  crashed predecessor's lease to expire.

### Scale-out (`bus.type: kafka`)

```
             ┌──────────────┐   <prefix>.items         ┌───────────────┐  <prefix>.candidates  ┌────────────────┐
 sources ──► │ ingest tier  │ ── (partitioned by rk) ─►│ detect workers│ ─ (by tenant) ───────►│ correlate tier │──► store / outputs / notify
             │ stage A      │                          │ stage B       │                       │ stage C, graph │
             └──────────────┘                          └───────────────┘                       └────────────────┘
                    ▲                                         │ state snapshots + offsets              │
  api pods (UI, REST, push ingest)                            ▼                                        ▼
                    └────────────────────────────── PostgreSQL (shared store) ◄────────────────────────┘
```

- **Ingest** (`ala worker --role ingest`, and the API pods for pushed data) runs stage A. It
  stores events, updates the graph and publishes items to `<prefix>.items`, keyed by `rk`.
- **Detect** (`ala worker --role detect`, N replicas) workers form one consumer group, and each
  owns a set of item partitions.
  - **On assignment:** a worker restores the partition's state snapshot. The snapshot holds the
    detector state plus `__bus_offset`, and consumption starts right after that offset, or at
    offset 0 when there is no snapshot.
  - **During processing:** every `snapshot_seconds` the worker saves state and offset together.
    It then commits the Kafka offset.
  - **On revocation:** the worker snapshots first and then gives the partition up.
  - **Fencing:** a `detect-partition-<p>-owner` key in the store identifies the current owner. A
    worker that lost its partition, for example after a long GC pause, cannot overwrite the new
    owner's snapshot.
- **Correlate** (`ala worker --role correlate`) consumes `<prefix>.candidates`, partitioned by
  tenant, so each tenant's incidents are built in one place.
  - **Restart:** a correlator rebuilding its cache after a restart looks up open detections in
    the store, and reuses them rather than creating duplicates.
- **Bus security:** payloads are AES-GCM encrypted with the tenant key, with the topic as
  associated data. A message whose tenant, topic or ciphertext has been altered is rejected. The
  Kafka client defaults to SASL_SSL with SCRAM-SHA-512 and hostname verification. In production,
  plaintext is refused unless `allow_plaintext` is set.

**Failure semantics.** Processing is at-least-once. If a detect worker crashes, the events since
its last snapshot are reprocessed. Event and detection IDs are deterministic, so detections and
incidents come out the same, but per-detection event counts can be higher than in an
uninterrupted run. Scores are not inflated, because the noisy-or blend saturates per signal. The
test suite checks this with rebalances (one, then three, then two workers) and a simulated crash.

## Analyst-facing services

- **REST API** (`/api/v1`, FastAPI) and the single-page UI (`/`). The UI has these tabs:
  - incidents
  - detections
  - graph
  - ATT&CK coverage
  - compliance
  - source health
  - orchestrator: live status, questions and suggested actions
  - attack patterns, integrations and change history
  - LLM models
  - admin
- **Console backend** ([console.md](console.md)). `assistant` answers questions with read-only tools.
  `changes` is the only path for changes to incidents, verdicts, suppressions, rules, patterns and
  integrations: it checks the permission, snapshots, applies, snapshots again, signs and audits.
  `integrations` stores connections, with encrypted credentials. Other processes notice changed rules
  and integrations through a generation counter in the store.
- **Live updates** use server-sent events (`/api/v1/stream`) that read the store, so they also show
  work done by other ALA processes. Each one says whether it is news: a new alert or new activity on an old
  one is announced by the bell, a new owner or a verdict only updates the list.
- **Masking.** Every JSON response to an auditor or read-only user passes through one redactor
  (`security/masking.py`) on its way out.
- **Graph analytics:** risk propagation (personalised PageRank), attack paths to critical assets,
  and novel edges. Nodes and edges are labelled alerted, at-risk, novel or baseline.
- **AI assistant:** builds a guarded prompt from an incident's evidence. It returns a summary, a
  triage suggestion and next steps, or answers a question. See [llm.md](llm.md).
- **Notifications and write-back:** these are signed and spooled. Delivery retries without
  blocking the pipeline.
- **Housekeeping** (`pipeline/maintenance.py`) runs in `serve` and in the ingest and correlate
  workers.
  - Per process: it replays the alert spool every minute, so alerts from a SIEM outage are
    delivered later and never lost, and it sends held e-mail digests every 15 minutes.
  - Once per store, behind a lease: it sends breach-deadline reminders every minute and runs the
    daily retention purge.

## Code map

| Package | Purpose |
|---|---|
| `parsers`, `schema` | Source parsers and the event and detection models |
| `enrich` | Assets, identities, GeoIP, threat intel |
| `detect` | Sigma engine, ML scoring, external alerts, score blending |
| `features`, `explain` | Feature families and state, TreeSHAP, explanation text |
| `correlate`, `graph` | Detections → incidents; the entity graph and analytics |
| `pipeline` | Engine, partitions, bus, distributed workers, lease |
| `ingest`, `output`, `notify` | Connectors, SIEM writers, notification channels |
| `cloud` | Signing in to nine cloud vendors and services, reading their logs, shared names for what they record |
| `siem` | Dashboards, alerts and rules that ALA creates in Splunk, Elastic, OpenSearch and Wazuh |
| `mitre`, `data` | ATT&CK, MITRE's detection guidance, the community rules |
| `feedback` | Model registry, training, release gates, rollback |
| `llm` | Providers, prompt guard, hardware-aware model selection, benchmark |
| `pcap` | Capture reader, protocol decoders, packet detections, Wireshark |
| `compliance` | Frameworks, checks, reports, breaches, retention |
| `security` | Crypto, secrets, RBAC, passwords, TOTP, audit, rate limits, SSRF guard, sanitising |
| `assistant`, `changes`, `integrations` | Orchestrator assistant, recorded changes with rollback, connections made in the console |
| `api`, `ui`, `cli` | Interfaces |
| [`clients/`](../clients/README.md) | Rust shipper, Go endpoint agent, Java SDK |
| `sim` | Simulated organisation and packet captures with seeded attacks |
