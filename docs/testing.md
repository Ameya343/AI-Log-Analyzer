# Testing

## Running the tests

```bash
pip install -e ".[ml,shap,dev]"         # ml (LightGBM) only to exercise that optional backend
pytest                                  # whole suite (about 31,700 tests; split it, see below)
pytest -m "not slow"                    # quick run, skips training and performance tests
pytest tests/test_security.py -q        # one area
pytest --ignore-glob="tests/test_gen_*" # without the generated suites (about 13,600 tests)
pytest tests/test_gen_security.py -k ssrf   # one generated family
pytest --cov=ala --cov-report=term      # with coverage
```

The files don't depend on each other, so you can split them over three or four `pytest` processes. The whole
suite then takes about ten minutes on a 12-core laptop. `test_roles.py`, `test_rulepack.py`, `test_siem.py` and
`test_gen_parsers_fuzz.py` take longest, so put them in different processes.

Generated tests are seeded from their test ID, so a failure such as
`test_gen_pcap.py::test_mutated_packet_is_rejected_or_analysed_safely[187-flip]` reproduces exactly
on any machine.

### Opt-in tests

| Tests | Enable with | Needs |
|---|---|---|
| PostgreSQL (`test_postgres.py`) | `ALA_TEST_POSTGRES=pgserver` (embedded server via `pip install pgserver`) or `ALA_TEST_POSTGRES=postgresql+psycopg://user@host/db` | `psycopg[binary]` |
| Live local LLM (`test_llm.py`) | `ALA_LIVE_OLLAMA_MODEL=qwen3.5:4b` | Ollama with that model pulled |
| tshark (`test_pcap.py`) | Runs automatically when tshark is on the PATH or in the Wireshark install folder | Wireshark |

Security scans:

```bash
bandit -c pyproject.toml -r src
pip-audit
```

## What the suite covers

| File | Area | Highlights |
|---|---|---|
| `test_parsers.py` | Normalisation | Every source family: Windows XML/JSON, Sysmon, Linux auth/auditd, DNS, firewalls, Zeek, Suricata, cloud audit logs. Malformed input. Encoded PowerShell decoding |
| `test_sigma.py` | Rules | Sigma modifiers and condition grammar, correlation rules (count and temporal), shipped rules fire on samples, legacy ATT&CK tags translate to v20.1, conversion to Splunk/ES\|QL/Wazuh |
| `test_treeshap_ml.py` | ML and explanations | Exact TreeSHAP matches brute-force Shapley values; feature text; signed explanations |
| `test_pipeline_e2e.py` | Pipeline | Every seeded attack in the simulated organisation is detected; no incident from benign activity; related activity grouped and unrelated attacks kept apart; idempotent replay; partition count does not change results (slow); scoring formula |
| `test_graph_training_cli.py` | Graph, models, CLI | Attack paths, risk propagation, tenant isolation; release gates, rollback, models loading on nodes without the file; CLI commands |
| `test_connectors.py` | Ingestion | Checkpoints are committed only after processing, ALA never reads back its own alerts, syslog limits |
| `test_notify_outputs.py` | Write-back and notifications | Splunk HEC, Elastic/OpenSearch bulk with monthly indexes, Wazuh newline-framed syslog, signed webhooks, e-mail with digests, escaping, SSRF, spool replay after an outage |
| `test_api.py` | REST API and UI | Security headers, login errors and lockout, cookie flags, rate limits, MFA enrolment by scanning the QR code, replay, CSRF, RBAC per role, tenant isolation, auditor access, breach clocks, request size limit, health/metrics |
| `test_security.py` | Security of ALA | Keys and signatures, field encryption, pseudonymisation, password and TOTP rules, QR codes read back by an independent decoder (zxing-cpp), lockout, rate limits, prompt-injection fencing, tampered model artifacts, proxy-aware client IPs, safe exports |
| `test_llm.py` | AI assistant | Remote-provider refusal, Ollama cloud models treated as remote, masking, citation validation, hardware-aware recommendations, Claude provider request shape (mocked); every answer format has an end, and an answer that was cut off is never shown as a whole one; ALA writes the search queries, and one that a model wrote is recognised in seven query languages |
| `test_pcap.py` | Packet captures | pcap/pcapng parsing, fuzzed malformed captures, ARP and DNS spoofing, cleartext logins, Wireshark filters (tshark) |
| `test_console.py` | Console backend | Snapshots, signatures and rollback (conflicts, tampered records, double use), suggestions (acknowledgement, owner, expiry), LLM tool use with a scripted model (permissions, invented citations, injected log text, masking for remote models), integrations (SSRF, write-only credentials, tenancy), attack patterns (hot reload, tenant scope, bad input), live stream |
| `test_console_security.py` | Console security | Every GET route read as both masked roles, looking for real names and IPs; stored credentials never sent to a new address; one active LLM; masking policy |
| `test_clients_e2e.py` | Rust, Go and Java clients | The real programs against a live ALA server: follow, rotate, resume, heartbeat, signed webhooks and alerts; the agent masks secrets exactly as ALA does. Skipped when a toolchain is missing |
| `test_fastpath_diff.py` | Rust parser | The Rust and Python parsers give identical events on the same lines, and their filters for secrets the same text |
| `test_compliance.py` | GRC | Framework consistency, regulatory retention floors and breach clocks, signed tamper-evident reports, attestation, breach reminders sent once across pods, daily retention purge |
| `test_distributed.py` | Scale-out | Bus payload encryption and forgery rejection; identical results to single-node through rebalances, crashes and restarts; stale-owner fencing; concurrent writers; audit-chain forks; single-node lease |
| `test_postgres.py` | PostgreSQL | The same pipeline, compliance and scale-out results on PostgreSQL as on SQLite; long-value clipping; a restart of the database server while ALA runs; old accounts encrypted while several servers start at once; no readable names in a full database dump; at most two administrators when four servers add and remove them at once |
| `test_cloud.py` | Cloud connections (501 tests) | Signing requests the way each vendor documents it; only the listed reading calls; paging, late records, throttling, expired page links, several accounts; damaged answers; a restart goes on where it stopped |
| `test_cloud_logs.py` | Cloud logs (826 tests) | 41 documented records of AWS, Azure, Google, Oracle, Alibaba, IBM, Microsoft 365, Workspace, Okta, GitHub and Bitbucket; about 150 vendor names for the same act; the shared rules fire for every vendor |
| `test_cloud_console.py` | Clouds in the console (31 tests) | Every vendor from the form to events in ALA; wrong credentials; several vendors with one that is down; roles and organisations |
| `test_rulepack.py` | Detection rules (3,661 tests) | Every community rule loads and fires on an event made from its own conditions; every rule of ALA fires on its sample; ordinary work stays quiet; hostile text cannot stall a pattern |
| `test_content.py` | ATT&CK and rule pages (21 tests) | Every technique has a rule or guidance; search; author credits in alerts and mails; loading a new rule release, with zip bombs and unsafe YAML; one incident across three clouds |
| `test_siem.py` | Content in SIEMs (108 tests) | Preview, writing, a failure half-way, rollback and removal for Splunk, Elastic, OpenSearch and Wazuh; other people's objects stay untouched; two organisations in one SIEM; refused calls |
| `test_siem_rules.py` | Translated rules (3,587 tests) | Every rule that can be translated is run by a small interpreter of each SIEM's query language on matching and non-matching events, and must agree with ALA's own engine |
| `test_conflicts.py` | Parts together (98 tests) | No rule ID twice; one event gives at most one alert; the same event by two routes counts once; ALA's alerts coming back through Splunk, Elastic and Wazuh; names and numbers next to content installed by hand |
| `test_accounts.py` | Accounts (374 tests) | Setup code and first administrator, including simultaneous requests; sign-up, approval and rejection; answers that reveal nothing about who has an account; password policy; ML-KEM-1024 + X25519 key wrapping, tampering and swapped fields; every file on disk searched for names, e-mail addresses and passwords; upgrade of an old database, interrupted or shared between servers |
| `test_roles.py` | Users and roles (1,124 tests) | At most two administrators on every path (creating, promoting, enabling, approving, command line, old databases, simultaneous requests); the last one cannot go; every built-in role against a hand-written table; custom roles, with refused combinations; every mix of rules from several roles; severity and suppression limits on the pages, in suggestions and when undoing a change; temporary passwords; two-factor sign-in demanded by a role; sessions and live connections end when rights change |
| `test_ui.py` | Console pages (148 tests) | Every file of the console is served; no inline code, no markup built from text; every element, icon, privilege and API address the scripts use exists; the graph's selection and layout; an absent part never shows as "null"; the bell announces attacks and not a new owner or a verdict |
| `test_gate.py` | Only logs come in (320 tests) | Refused Splunk searches and index patterns; user lists, saved searches, web pages, programs and binary data in an answer; endless and oversized answers; redirects; forged `ala.*` fields; lines that pretend to be ALA's own alerts |
| `test_injection.py` | Prompt injection (438 tests) | Injection text in 16 languages and many disguises; harmless text left alone; a model that is fully taken over and tries to hide, change or leak something in every way the console allows |
| `test_compliance_matrix.py` | GRC breadth (257 tests) | One case per framework, per control, per check (on a populated and an empty tenant) and per breach duty; signed report build/verify, cross-tenant refusal, HTML/CSV injection safety and attestation for all five frameworks; retention-floor combinations |
| `test_notify_matrix.py` | Notification breadth (99 tests) | Slack/Teams/webhook escaping, truncation and link placement; webhook HMAC; SSRF refusal across every channel and unsafe URL; signed-alert tamper-evidence per field for detection and incident alerts |
| `test_treeshap_matrix.py` | ML explainability breadth (184 tests) | Exact SHAP against the brute-force oracle and the Shapley axioms (efficiency, dummy, determinism) over a grid of seeds, depths and feature counts; ensemble, isolation-forest and classifier additivity; the path-length normaliser |
| `test_distributed_matrix.py` | Scale-out breadth (115 tests) | Encrypted bus envelope round-trip across tenants/topics/shapes, tamper, cross-tenant forgery, wrong-topic AAD, malformed frames; in-memory bus assignment/offsets/rebalance/crash; engine-lease fencing |
| `test_graph_matrix.py` | Graph breadth (117 tests) | Attack-path admin-relation and admin-port filtering, direction, depth, limit and cycles; risk-propagation seeding, decay, cap and damping; classification thresholds; neighbourhood subgraphing |
| `test_connectors_matrix.py` | Ingestion breadth (96 tests) | File tailing across line endings, encodings, blank lines, globs, multiple files, limit batching, gzip and rotation; overlong lines never emitted unbounded; `build_connector` type dispatch and case-insensitivity |
| `test_console_security_matrix.py` | Console access control (71 tests) | Every protected endpoint refuses unauthenticated callers; mutations need a CSRF token; one tenant's session never sees another's identities; masked roles get no identities while analysts do; read-only and auditor roles cannot mutate |
| `test_clients_contract.py` | Client↔server contract (167 tests) | The ingest and heartbeat protocol the Rust/Go/Java clients speak, without needing their toolchains: every one of the 125 source types is accepted, NDJSON/JSON/gzip bodies, size limits, scope enforcement (ingest cannot read, analyst cannot ingest), garbage tokens, heartbeat validation |
| `test_web_rules.py` | Web attack rules (152 tests) | Password guessing, a guessed password, refused and then opened administration pages, account lists and searches for hidden pages, on many kinds of sites and log formats; what must stay quiet: people who mistype, administrators at work, broken links, staff who browse |
| `test_graph_web.py` | Web requests in the graph (10 tests) | Which server an alerted address sent requests to, how many were recorded, limits, hidden names, and what the page writes |
| `test_explain.py` | Reasons in words (138 tests) | An alert is named after its strongest rule and explained with the same one; of a long list or value only what was found is said; correlations and behaviour rules say what they counted; every sentence about a model feature agrees with its value, whichever way it moved the score, and with the numbers of the rule beside it; one login, two logins; the console uses the same words |
| `test_pivots.py` | Search queries of alerts and incidents (50 tests) | They find the right events in a Splunk stand-in, cover the time of every alert, a hostile name from a log stays text, and Wireshark itself accepts every filter (where tshark is installed) |
| `test_redact.py` | Taking secrets out of text (200 tests) | Passwords are found where 86 kinds of command line, address and record expect them; private keys and well-known kinds of tokens; ordinary evidence and the names of all shipped rules and techniques stay as they are; 40 kinds of hostile long lines cannot keep the server busy |
| `test_startup.py` | Starting and stopping (21 tests) | A wrong configuration or a database that refuses the connection gives one line that names the setting, not a traceback; a failed start does not block the next one; a service manager can stop the server while a console page is open, and its state is saved; the documented Docker steps fit together |
| `test_packaging.py` | Packaging (45 tests) | The PyInstaller spec, per-OS build scripts, Inno Setup script, Linux package scripts, release config and Docker compose are present and consistent: entry point, data globs match the wheel, one version number everywhere, a Linux package that keeps the key to root, the MIT licence in every build, settings files of older copies still load, and no private key is under `src/` |

### Generated suites (`tests/test_gen_*.py`)

These check properties over thousands of inputs rather than single examples. Expected results come
from an independent source: a reference implementation, brute force, the RBAC table or the
ATT&CK data. They never come from the code under test.

| File | Tests | What is checked |
|---|---|---|
| `test_gen_attack.py` | 883 | Every ATT&CK v20.1 technique, revoked ID, deprecated ID and tactic resolves, names, maps to tactics and normalises tags; kill-chain order |
| `test_gen_sigma_diff.py` | 1,620 | Sigma matching (exact, contains, startswith, endswith, all, any, cased, wildcards, regex) against a reference matcher on random values and events |
| `test_gen_parsers_fuzz.py` | 4,680 | All parsers, cloud formats included, on mutated real records (type swaps, deleted keys, byte flips, junk). A parser either rejects cleanly or emits well-formed ECS; the whole engine then processes the record without error |
| `test_gen_crypto_bus.py` | 1,352 | Encryption round trip and tamper, wrong tenant, wrong AAD and garbage tokens; Ed25519 signatures; pseudonyms; MACs; bus codec round trip, header swap and corruption; partitioning |
| `test_gen_security.py` | 2,184 | Output encoders per sink (HTML, CSV, e-mail and syslog headers, filenames); e-mail header injection; secret redaction corpus; SSRF guard, including IPv4 wrapped in IPv6; DNS rebinding after validation; IP parsing against `ipaddress`; CIDR and range tables against brute force; JSON limits; password hashing and policy |
| `test_gen_scoring.py` | 1,651 | Severity bands; noisy-or; detection blend bounds, floor, ML-only cap and monotonicity; score recomputable from stored components; incident formula; kill-chain stage counting against brute force |
| `test_gen_time.py` | 1,160 | 18 timestamp formats round-trip to the same instant; malformed and near-miss strings raise `TimeParseError` only; ISO output for any year; offsets; durations |
| `test_gen_llm_guard.py` | 500 | Prompt injection hidden with case, spacing, zero-width, fullwidth, Cyrillic/Greek look-alikes, bidi and Unicode tag characters is flagged and removed; fence markers cannot be forged; benign text in many scripts passes unchanged; pseudonymisation round-trips; citations and output clipping |
| `test_gen_pcap.py` | 1,862 | Each of 288 packets mutated three ways; every link-layer framing decodes to the same packet; random bytes on every link type; pcapng equals pcap; mutated and truncated captures fail closed |
| `test_gen_api_matrix.py` | 2,258 | Every protected route × 18 principals (14 roles, platform admin acting on a tenant, 3 API tokens) against the RBAC table; 401 without credentials; CSRF on every state-changing route; cross-tenant header refused; route permissions pinned to a reviewed policy table |
| `test_gen_e2e_seeds.py` | 144 | The acceptance checks on 6 more simulated organisations: every scenario detected, no benign incidents, unrelated attacks kept apart, ATT&CK mapping, severity |

**Mutation checks.** For the most important fixes, each new test was confirmed to fail when its
fix is removed:

- duplicate detections after a correlator restart;
- lost batches under concurrent writers;
- audit-chain forks;
- PostgreSQL over-long values;
- unscheduled housekeeping;
- spool leftovers being overwritten;
- a missing daily guard on the retention purge.

For the generated suites, each fix below was put back in memory and the suite rerun. All 14 were
caught; the number is how many tests failed.

| Bug re-introduced | Failing tests |
|---|---|
| Sigma values ending in `\` | 50 |
| `decrypt` raising raw errors on malformed tokens | 258 |
| SSRF guard ignoring IPv4 embedded in IPv6 | 121 |
| No connection-time pinning (DNS rebinding) | 56 |
| NaN in noisy-or | 62 |
| Unclamped rule scores | 50 |
| NaN asset criticality | 111 |
| Pseudonym corruption by sequential replacement | 37 |
| No Unicode folding in injection screening | 162 |
| RBAC allowing every permission | 233 |
| No schema enforcement after parsing | 19 |
| Old secret-redaction patterns | 132 |
| `verify_password` raising on a corrupt hash | 60 |
| pcapng truncation and absurd timestamps | 5 |

For the console, 12 more bugs were put back the same way, and all were caught: masking switched off,
unredacted conflicts, no tamper check, no conflict check, credentials following a changed address, a
second LLM, no SSRF check, unmasked questions to a remote model, unchecked citations, unchecked tool
permissions, uncleaned log text, and a live stream that ignores the session.

For accounts, the logs-only gate and the injection rules, 26 protections were removed one at a time in a
throwaway copy. At first the tests missed two of them: a check on which incidents a suggestion may name, and the
size limit during a download. Both got a new test, and now all 26 are caught.

For the clouds, the SIEM content and the conflicts between the parts, 27 protections were removed in the same way. At first
the tests missed 6: the address of a request without a user, Wazuh numbers when they run short, a change in the SIEM just
before writing, the size limits for rule archives (two checks that stand in for each other), and cloud identities in
two of the places where they are hidden. Each got a direct test, and now all 27 are caught.

For users and roles, 28 protections were removed in the same way. The tests missed two: the lock that stops two
administrators from removing each other at the same moment on different servers, and the rule that one role which
demands two-factor sign-in is enough when a user has several. Both got a new test that fails without the
protection, so all 28 are covered. The lock can only be tested on PostgreSQL, in `test_postgres.py`.

## Tests per component (at least 100 each)

Counting every file that exercises a component, each has well over 100 tests. The thin single-file areas
were brought up with the `*_matrix` and `*_contract` files above.

| Component | Tests | Files |
|---|---:|---|
| Normalisation / parsers | ~5,540 | `test_parsers`, `test_gen_parsers_fuzz`, `test_cloud_logs` |
| Detection rules / Sigma | ~9,050 | `test_sigma`, `test_gen_sigma_diff`, `test_rulepack`, `test_siem_rules`, `test_web_rules` |
| ML and explanations | ~1,980 | `test_treeshap_ml`, `test_treeshap_matrix`, `test_gen_scoring`, `test_explain` |
| Scoring / correlation / pipeline | ~1,810 | `test_gen_scoring`, `test_pipeline_e2e`, `test_gen_e2e_seeds` |
| Graph | 138 | `test_graph_training_cli`, `test_graph_matrix`, `test_graph_web` |
| Ingestion / connectors | ~430 | `test_connectors`, `test_connectors_matrix`, `test_gate` |
| Notifications / write-back | 111 | `test_notify_outputs`, `test_notify_matrix` |
| REST API | ~2,280 | `test_api`, `test_gen_api_matrix` |
| Security of ALA | ~3,830 | `test_security`, `test_gen_security`, `test_gen_crypto_bus`, `test_redact` |
| AI assistant / prompt injection | ~1,010 | `test_llm`, `test_gen_llm_guard`, `test_injection` |
| Packet captures | ~1,886 | `test_pcap`, `test_gen_pcap` |
| Console / assistant backend | ~340 | `test_console`, `test_console_security`, `test_console_security_matrix`, `test_content`, `test_ui` |
| Compliance / GRC | 270 | `test_compliance`, `test_compliance_matrix` |
| Scale-out | 138 | `test_distributed`, `test_distributed_matrix`, `test_postgres` |
| Cloud connections | ~1,358 | `test_cloud`, `test_cloud_logs`, `test_cloud_console` |
| SIEM content and searches | ~3,840 | `test_siem`, `test_siem_rules`, `test_conflicts`, `test_pivots` |
| Accounts and roles | ~1,500 | `test_accounts`, `test_roles` |
| ATT&CK data | 883 | `test_gen_attack` |
| Time handling | 1,160 | `test_gen_time` |
| Clients (server contract) | ~185 | `test_clients_contract`, `test_clients_e2e`, `test_fastpath_diff` (+ native Rust/Go/Java suites) |

Packaging (`test_packaging.py`, 45 tests) is build tooling rather than a runtime component; it is validated by
those consistency checks plus real installations on Windows, Ubuntu and AlmaLinux (below), not by a 100-test suite.

## Packaging

**Installers (see [../packaging/README.md](../packaging/README.md)).** One PyInstaller spec builds a
one-folder app for each OS (compiled bytecode, not source); the per-OS scripts wrap it (Inno Setup on Windows,
`.app`/`.dmg` on macOS, `.deb`/`.rpm`/`.tar.gz` on Linux) and the root Dockerfile builds the image. Each build script
starts the frozen server and checks `/api/v1/health`, so a missing hidden import is caught at build time.

What was actually built and tested, on a Windows 11 laptop and in Linux systems under WSL 2 on it:

| Artifact | Built here | Tested here |
|---|---|---|
| Windows `ala.exe` (one-folder) | yes | yes - `--version`, `keygen`, `demo`, and `serve` answering `200 {"status":"ok"}` on `/api/v1/health`, then stopped |
| Windows `ALA-Setup-<ver>.exe` | yes, with Inno Setup 6.7.3 | yes: installed, used, upgraded and uninstalled on Windows 11, see [Latest results](#latest-results) |
| macOS `.app` / `.dmg` | no - needs a Mac | no |
| Linux `.deb` | yes, on AlmaLinux 9 | yes, on Ubuntu 22.04: installed, used, updated, restored on a clean system and uninstalled, see [Latest results](#latest-results) |
| Linux `.rpm` | yes, on AlmaLinux 9 | yes, on AlmaLinux 9, the same steps |
| Linux `.tar.gz` | yes, on AlmaLinux 9 | yes, on both, started by an ordinary user |
| Docker image | yes, version 1.0.1 with Docker Engine 29 on Ubuntu 22.04, with `kafka`, `postgres` and `cloud` | yes, with the steps in [install.md](install.md#docker), so with a read-only root file system, no capabilities and uid 10001. Building took 83 seconds. The 1.0.0 image also ran on Docker Desktop, where it read 26,848 recorded log lines in about 15 seconds and raised the expected alerts |
| Release Compose file (`packaging/docker/compose.yaml`) | the 1.0.0 image | yes, healthy after 5 seconds. Not run again with 1.0.1 |

## Latest results

| Check | Result |
|---|---|
| Full suite of 1.0.1 (31,747 tests, with the opt-in PostgreSQL ones) | 31,746 passed, 0 failed, 1 skipped (the live LLM test, which was run on its own); about ten minutes in seven parts, three at a time |
| Clouds and SIEM pages in a real browser (headless Chrome, stand-in SIEMs) | Preview, create and remove in all four SIEMs; every page of the menu at 1440 and 390 pixels without script errors and without a page wider than the screen |
| Two-factor QR code in a real browser | Read from screenshots at desktop and phone size, also turned, blurred, smaller and darker. The key taken from the image signed the administrator in. The page contacted only ALA. Not tried with a physical phone |
| Mutation checks | 107 of 107 covered (14 in the table above, 12 for the console, 26 for accounts, the logs-only gate and prompt injection, 28 for users and roles, 27 for clouds, SIEM content and conflicts) |
| Windows program (`ala.exe`) | Built here with PyInstaller 6.22 (one-folder `dist\ala\ala.exe`, ~18 MB). Smoke test passed: `--version`, `keygen`, `demo`, which raised 16 incidents from the simulated attacks, and `serve` answering `200 {"status":"ok"}` on `/api/v1/health`, then stopped. The macOS tooling is written but was not run here (no Mac) |
| Windows installer 1.0.1 (`ALA-Setup-1.0.1.exe`, 53 MB) | Installed over the published 1.0.0: settings, master key and account were kept, the account signed in, and uninstalling kept the data |
| Windows installer 1.0.0 | Installed on Windows 11 without administrator rights, all 697 files in place, data folder closed to other users. Started from its Start menu entry; first administrator created with the setup code, signed in and two-factor setup opened in headless Chrome. The MIT licence text is installed with it. Installed over the first published copy, which still had a licence check: settings and master key were kept, old program files were gone and nothing was limited any more. Uninstalling removed the program, its menu and its entry under installed apps, and kept the data |
| Linux packages 1.0.1 (`.deb` 73 MB, `.rpm` 77 MB, `.tar.gz` 97 MB) | 32 of 32 checks on AlmaLinux 9 and on Ubuntu 22.04, both under WSL 2 with systemd: own user without a login, key for root only, data for ALA only, reachable from the same computer only, first administrator with the setup code, log lines taken in, updated without losing key, settings or accounts, removed without losing data, and a backup restored on a clean system. The commands were taken from [install.md](install.md); only the download address was a local folder. That a damaged file stops the installation was added afterwards and checked on its own, with a good and a damaged file |
| Company server, on Ubuntu 22.04 | 16 of 16 checks: PostgreSQL 14, also with an encrypted connection and a checked certificate; nginx with HTTPS, the visitor's real address in the audit log, a made-up address ignored, live updates and uploads through the proxy; and ALA with its own certificate. After a restart ALA answers in 5 seconds |
| Docker 1.0.1, on Ubuntu 22.04 | 14 of 14 checks: built, healthy, no root rights, key file closed to other users of the computer, Git leaves key and settings out, stopped in 7 seconds with a console page open, started again with its accounts, backed up |
| Recorded attack from the lab, read by a new ALA with default settings and only the shipped rules | 26,848 log lines in about 15 seconds: 15 alerts in two incidents (86 and 80, both high), one for each attacking address. The normal viewers raised none |
| Users and roles in a real browser (headless Chrome, real `ala serve` on an empty folder) | 33 of 33 steps: first administrator with the setup code and two-factor sign-in, no sign-up afterwards, new user with a one-time temporary password, third administrator refused, custom role made and given to a user, L1 refused by the server, role changed, password reset, account disabled. Afterwards the data folder contained none of the names, e-mail addresses or passwords in readable form |
| Console pages in a real browser (headless Chrome) | 31 of 31 steps with data: overview, filters, assigning, closing, limits of L1, suppressing and undoing, graph, themes, phone menu. 6 of 6 steps for a suggestion: reason, tick, apply, roll back. Every page was opened as administrator (light and dark), auditor, incident responder and L1, also at phone size (390 and 320 pixels), without script errors and without a page wider than the screen |
| Hidden names in a real browser | Auditor (23 views) and viewer (29 views): text, tooltips, labels and field values of every page, eight incidents and the orchestrator's answers contained no real user name or address from the logs, only pseudonyms (apart from fixed example text such as `user:alice` in a search field). An analyst's pages, searched the same way as a control, showed 8 names and 36 addresses. Names of colleagues an incident is assigned to stay visible by design |
| Clients | Rust: 14 unit tests, clippy clean. Go: 19 tests, vet clean, builds for Linux, macOS, FreeBSD and Windows. Java: 11 self-tests, no compiler warnings. All three also run against a live ALA in `test_clients_e2e.py` |
| PostgreSQL (embedded pgserver) | 11 tests in `test_postgres.py` passed, and 149 of the tests for conflicts, cloud connections and rule pages (all but one that uses the command line with SQLite). The account and role tests also passed on PostgreSQL instead of SQLite, except two that are written for SQLite: one searches the database files and has its own PostgreSQL version, the other checks the command line with a SQLite configuration. The console and injection tests passed there earlier, before the last small fixes |
| Servers upgrading one PostgreSQL database at once | 22 rounds of 6 servers without a failure. Before the fix, 21 rounds gave 29 failures |
| Line coverage | 87% (17,603 statements), measured before the QR code and the users and roles were added |
| bandit | 0 high, 0 medium, 25 low (reviewed; see [security.md](security.md)) |
| pip-audit | 1 advisory: lightgbm 4.7.0, CVE-2026-92786, no fix released yet. lightgbm is optional and no longer in the default image ([security.md](security.md)) |
| Wireshark colouring rules | All 10 compile in tshark 4.6; 3 match packets in the simulated capture |
| Helm chart | `helm lint` passes in single-node and scale-out modes (Helm 4.3.3) |
| Elastic mapping | All 45 simulated alert documents validate against the index template |

## Model release gates

Each model is held back until it meets all of these on held-out data:

- recall ≥ 0.90
- false-positive rate ≤ 0.01
- explanation agreement ≥ 0.90

Explanation agreement means the top features match the injected attack signal. On the
*simulated* training data, some starter models miss a gate: `dns_domain` (explanation agreement
0.66), the process classifier, and the `auth_user` anomaly model. They are therefore not
approved automatically. This is expected for models trained on synthetic data. Retrain them on your own data with
analyst verdicts.

## Known limits (documented, not bugs)

- **Bare epoch numbers** are told apart by size. Epoch *milliseconds* before 1973-03-03 (below
  1e11) are therefore read as seconds and rejected as out of range. Real log sources do not send
  such values; the generators use instants from 1975 on.
- **Prompt-injection screening is heuristic.** It unwraps the disguises listed in
  [security.md](security.md#prompt-injection), but nobody can list every way to phrase an instruction. One
  known gap: in languages other than English, an invisible character used *both* inside words and in place of
  spaces. The controls that matter do not depend on screening. Log data is fenced with random markers and
  declared untrusted, the model cannot change anything itself, and its suggestions to hide something need
  verdicts from people.
- **Prompt-injection tests use a scripted model.** They show that a fooled model gets nowhere. How often a
  particular real model is fooled was not measured.
- **Tenant webhooks connect directly.** Webhooks, Slack, Teams, Jira and ServiceNow channels
  ignore `HTTP(S)_PROXY`. This is deliberate: each connection is pinned to the address the SSRF
  check approved, and a proxy would resolve the name again. Allow these destinations in the egress
  NetworkPolicy instead.
- **Redaction errs towards masking.** `password <word>` and `token <word>` are masked even in
  prose. Common English words (`for`, `reset`, `expired`, `bucket` and similar) are exempt, so
  sshd's "Accepted password for root" stays readable.

## Not verified against live systems

These parts were built to each product's documented formats and checked offline only:

- **Docker.** The single-node and the release Compose file were run (see above). The scale-out file, which needs
  Redpanda, was not.
- **Linux.** Tested under WSL 2, not on real servers or in a cloud. Red Hat's SELinux was not active there, so the step
  for it in [install.md](install.md) comes from the documentation. Debian, Rocky, Oracle and Red Hat Enterprise Linux
  itself were not tried, only their relatives Ubuntu and AlmaLinux.
- **macOS.** The build script `packaging/macos/build.sh` is written and checked for consistency, but was not run (no Mac).
- **Signatures.** None of the packages is code-signed; see `packaging/README.md`.
- **Helm chart.** `helm lint` (Helm 4.3.3) passes for both single-node and scale-out values, with
  only the informational "icon is recommended" note. `helm template` output has not been reviewed,
  and the chart has not been installed on a test cluster.
- **Kafka transport.** The bus semantics are tested with an in-memory bus that mirrors
  Kafka's (rebalances, commits, crashes). The confluent-kafka client code has not run against a
  live broker. The scale-out Compose file with Redpanda is the quickest way to do that.
- **SIEM packs.** The Splunk app, the Wazuh decoders and rules, and the Elastic/OpenSearch
  templates and Kibana objects have not been installed on live instances. See the table in
  [../integrations/README.md](../integrations/README.md).
- **Throughput.** About 1,500 events/s (rules only) and about 500 events/s (with ML) per process
  were measured by hand on a laptop during development. There is no automated performance test,
  and scale-out throughput on a real cluster has not been measured.
- **Clouds.** The nine connections were built from the vendors' documentation and tested against stand-in servers.
  None has read from a live account.
- **Dashboards, alerts and rules in SIEMs.** They were written to stand-in servers and the translated rules were run
  by interpreters written for these tests. No live Splunk, Elastic, OpenSearch or Wazuh has loaded them.
- **Community rules on real traffic.** They fire on events made from their own conditions and stay quiet on the
  simulated organisation. How many false alarms they give in a real environment is not known; expect to switch some off.
- **Console integrations.** Connection tests ran against a real local Ollama and against mock servers.
  They have not run against live Splunk, Elastic, OpenSearch or Wazuh servers, or the Claude API.
- **Clients on other systems.** The Rust, Go and Java clients were run on Windows only. The Go agent
  cross-compiles for Linux, macOS and FreeBSD, but has not run there, and its systemd unit is
  untested. The Go race detector was not run, because it needs a C compiler.
- **Live LLM.** Only Ollama was tried with a real model (`qwen2.5:7b`, on this computer). The other providers
  are tested with mocked servers.
