# Security of ALA itself

ALA holds credentials for SIEMs, sees every log in the organisation, and can send alerts and
e-mails. That makes it a target. The design goal is that **compromising or abusing ALA must not
give an attacker a way into the networks and devices it watches**, and that tampering with ALA
must be detectable.

## Threat model

| # | Attacker | Wants to | Main controls |
|---|---|---|---|
| T1 | Anyone who can write a log line: a phishing victim's machine, a web user agent, a DNS name | Inject markup or scripts into the UI or e-mail, inject formulas into CSV, forge syslog records, steer the AI assistant, crash or stall the pipeline | Output encoding per sink (`security/sanitize.py`, `notify/channels.py`). E-mail header names and values cannot carry line breaks. Fenced, scrubbed LLM prompts with citation checks (`llm/guard.py`). Injection screening unwraps hidden, encoded and look-alike text in 15 languages besides English. Fixed rules limit what a fooled model can achieve: it cannot change anything, and a suggestion that hides something needs verdicts from people. See [Prompt injection](#prompt-injection). Prompt-injection text in logs is itself flagged (ATT&CK T1698). Every parsed event is type-checked against the schema, and lone surrogates and non-finite numbers are scrubbed, so no single field can poison a batch. |
| T2 | Supplier of a crafted input file: pcap, EVTX/XML, JSON, gzip | Crash ALA, exhaust memory, exploit a parser | Bounds-checked pcap/pcapng reader with size caps; truncation and absurd timestamps fail closed. `defusedxml` for XML. JSON size caps and nesting protection. Request and decompressed-size limits (10 MB / 64 MB). Malformed input is rejected, never fatal; 2,160 parser and 1,862 capture fuzz cases check this on every run. |
| T3 | Network attacker near the API | Steal sessions, brute-force logins, forge requests | TLS (direct or at the proxy). `HttpOnly`, `Secure`, `SameSite=Strict` cookies plus a CSRF token. scrypt password hashing, and a policy that refuses guessable passwords. Lockout after 5 failures. Login rate limit of 10/min. One answer for an unknown name, a wrong password and a locked account. There is no open sign-up, and the first administrator needs a setup code from the server. MFA (TOTP with replay protection) required for the roles that can do the most. `/health` does not disclose the version. |
| T4 | Low-privilege user or another tenant | Read other tenants' data or escalate | Every API route needs one privilege; see [Users and roles](#users-and-roles). Every query is scoped by tenant. Per-tenant keys. Viewers and auditors see pseudonymised users and IPs. |
| T5 | Insider or intruder with database access or a stolen backup | Read or crack login data, edit or delete evidence or the audit trail, plant a model | Usernames, e-mail addresses, password hashes and MFA secrets are encrypted with keys protected by post-quantum cryptography. See [Login data](#login-data). Hash-chained audit log per tenant with Ed25519-signed anchors. A unique `(chain, prev_hash)` index stops concurrent forks. Signed alerts, explanations and reports. Model artifacts carry a SHA-256 + HMAC that is checked before unpickling; a tampered file fails closed. |
| T6 | Tenant admin configuring an integration | Make ALA call internal services (SSRF), exfiltrate via webhooks | Outbound URL guard (`security/netguard.py`). It blocks loopback, link-local, private, CGNAT, reserved, broadcast and multicast ranges unless `allow_private_webhooks` is set. It also checks IPv4 addresses hidden inside IPv6: mapped, SIIT, IPv4-compatible, NAT64, 6to4 and Teredo. Cloud metadata endpoints are blocked in every form, even when private targets are allowed. Every connection is pinned to the address that passed the check, so DNS rebinding after configuration cannot redirect it. Notification rate limits. |
| T7 | Attacker on the message bus | Inject fake events or detections, read logs in transit | SASL_SSL with SCRAM-SHA-512 and hostname verification by default. Plaintext is refused in production. Payloads are AES-GCM encrypted with the tenant key and bound to their topic; forged or replayed-across-topic messages are rejected. |
| T8 | Someone who obtains the config file or a container image | Harvest secrets | Secrets are references (`env:`, `file:`, `vault:`), never values, and are redacted from logs. The container runs as non-root uid 10001 with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. The image holds no keys. |
| T9 | Attacker behind or spoofing a proxy | Dodge rate limits or poison the audit trail by forging `X-Forwarded-For` | Client IP is taken from `X-Forwarded-For` only when the direct peer is in `api.trusted_proxies`, reading right to left. Malformed hops fall back to the peer address. |
| T10 | A remote AI provider | Receive sensitive log data | Remote models are refused unless `llm.allow_remote`. Ollama "cloud" models count as remote. Users and IPs are pseudonymised before sending (`mask_remote`). Secrets are scrubbed from evidence. |
| T11 | An analyst feeding false verdicts | Poison retraining so attacks score low | New models must pass release gates on held-out data. Overriding a failed gate requires a detection engineer or administrator, a reason and an audit entry. `models rollback` is always available. |
| T12 | Anyone misusing the console or its assistant | Have the assistant act on injected log text, make a harmful change unnoticed, or steal stored SIEM credentials | The assistant has read-only tools with the asker's own permissions. A suggested action needs its owner, a confirmation and the normal permission. Every change is snapshotted, signed, audited and reversible, and a tampered record is never restored. Credentials are write-only and are sent only to the address they were entered for. |
| T13 | A compromised SIEM or log source, or an admin misusing a connector | Use ALA's credentials to read accounts or run commands, send ALA something other than logs, forge ALA's own fields | [Only logs come in](#only-logs-come-in): one search endpoint, validated searches and indexes, bounded answers, log-shaped records only, `ala.*` fields removed. |

## Login data

| Data | How it is stored |
|---|---|
| Password | **Never stored, not even encrypted.** Only a salted scrypt hash is kept, because a password that can be decrypted can be stolen. The hash is then encrypted like the fields below, so a copied database cannot be attacked by guessing passwords |
| Username, e-mail address, password hash, MFA secret | AES-256-GCM with a random key per account. Each value is bound to its account and field, so values cannot be swapped |
| The key of each account | Wrapped with **ML-KEM-1024** (FIPS 203, post-quantum) **and X25519** together, combined with HKDF-SHA-512. An attacker has to break both |
| "Is there a user called alice?" | A keyed HMAC-SHA-256 index, so that no name is needed in the table |
| Usernames in other tables (audit actor, assignee, "created by") | AES-256-SIV, which still allows exact lookups |
| Audit details, change records, reports, comments, suppression reasons, names of tokens and integrations, own rules | AES-256-GCM |

AES-256, HMAC-SHA-256 and HKDF need no post-quantum replacement: the best known quantum attack still leaves
them 128-bit strength.

**What this does not protect against:**

- **Someone with both the database and the master key** can read everything. Keep them apart.
- **Log content is not login data.** If a log line says that `alice` signed in to a server, that event keeps the
  name so that analysts can search for it. Command lines and similar sensitive fields are encrypted.
- **The connection between browser and ALA** is protected by TLS. Whether TLS uses a post-quantum key exchange
  depends on the browser and on the server's OpenSSL, not on ALA.
- **Signatures** on alerts, reports and the audit chain use Ed25519, which is not post-quantum. They protect
  integrity today. Data copied now cannot be read later because of them, so changing them is less urgent.

## Users and roles

| Rule | How it is enforced |
|---|---|
| Only administrators create users, roles and API tokens | Those privileges are reserved. No custom role and no token can hold them, and ALA drops them when it reads a role, even if somebody wrote them into the database |
| At most two administrators per organisation | A table with two places and a unique key per place, so that simultaneous requests and several servers cannot get past it. There is one function that changes roles, and it takes or frees a place in the same transaction |
| At least one administrator | The last one cannot be demoted or disabled, also when two administrators remove each other at the same moment |
| Nobody else knows a user's password | An administrator only gets a temporary one. It is shown once, works for 7 days, and opens nothing but the page for choosing an own password |
| Limits of a role hold everywhere | Severity and suppression limits are checked in the one place that makes changes, so they also cover verdicts, rollbacks, the orchestrator's suggestions and the API |
| Changes count at once | Roles are looked up on every request. A reset or a disabled account ends its sessions; live streams end too |
| Everything is recorded | New users, role changes, resets and custom roles are in the audit trail, and the `access_review` compliance check lists administrators and custom roles |

Hiding a button in the console is only a courtesy. The access-control tests send every request as every role.

## Only logs come in

ALA holds credentials for SIEMs and reads from them all day, so both directions are restricted
(`ingest/gate.py`).

**What ALA may ask.** A connector calls the one search endpoint of its product and follows no redirects.

- Splunk: a search expression only. Pipes, subsearches and macros are refused, because they can read accounts,
  send data away or delete events.
- Elastic, OpenSearch and Wazuh: named log indexes only. `*`, `_all` and system indexes are refused.
- Clouds: a fixed list of reading calls per vendor, to that vendor's own addresses (`cloud/client.py`).

**What ALA accepts.**

- JSON of a limited size. The limit applies during the download and after decompression.
- Only records that look like a log, with a time or a raw log line. User lists, saved searches, dashboards,
  configuration, web pages, programs and binary data are refused.
- Only the log fields of each record.

**What a log may say.** Fields in ALA's own `ala.*` namespace are removed from foreign records. Otherwise a log
could set its own score, hide itself from detection or influence model training.

Refused content is not stored. **Log sources** shows the source, the time and the reason.

## What ALA may write in a SIEM

Creating dashboards and alerts needs credentials with write access, so this is kept apart from reading logs
(`siem/`):

| Rule | What it stops |
|---|---|
| Its own privilege, `siem:deploy`; the connection itself is made by an administrator | An analyst account changing the SIEM |
| A fixed list of calls per product, only for objects whose names begin with ALA's mark | Changing users, settings or other people's dashboards, even with a wrong setting or a manipulated answer |
| A preview, a ticked box, and a refusal when the SIEM changed since the preview | Writing something the person did not see |
| All or nothing: if one object fails, the ones already written are put back | A half-finished state |
| A snapshot before each change, signed and with rollback | A change nobody can trace or undo |
| Rule text and names are quoted for each product, and a rule that cannot be translated exactly is refused | A rule from outside that carries a search command or script |
| The Wazuh manager checks the new rules before a restart, and restarts only when somebody ticked it | A manager that no longer starts |

## Prompt injection

No filter can stop every prompt injection, and no language model is immune to it. ALA therefore filters what it
can and then **assumes that the model has been fooled**. These rules are ordinary code that the model cannot
influence:

| Rule | What it stops |
|---|---|
| The model has read-only tools, with the asker's own permissions | Changing or reading anything the person could not |
| A suggestion needs a person who reads it, ticks the box and applies it | The model acting alone |
| Closing, suppressing, disabling or "harmless" is suggested only when verdicts given by people already support it | The usual goal of an attacker: having something hidden |
| Nothing that hides is suggested when the data contained injected text | The same, in a targeted attack |
| A suggestion may only name objects that a tool returned or the person asked about | Smuggled-in targets |
| ALA adds a table of facts from its own records and lists serious open incidents the answer leaves out | "Nothing to see here" answers |
| An answer that contains the secret fence marker is thrown away and audited | Forged data boundaries |
| Links, markup and hidden characters are removed from answers. Search queries come from ALA itself, and one that the model wrote gets a warning | Leaking data through a link; dangerous copy-and-paste |
| On an incident summary, "benign" becomes "needs more data" when the evidence contained injected text | A false all-clear |

The filter in front (`security/injection.py`) removes instruction-like text from log fields before a model sees
them. It covers English and 15 other languages, and undoes separators, percent, Base64, hex and escape encoding,
HTML entities, number-for-letter spelling, ROT13, reversed text, spaced letters and invisible characters. It
also raises a detection (ATT&CK T1698), so the attempt itself becomes visible.

## Keys

One master key (env, file or Vault) derives independent per-tenant keys with HKDF:

| Key | Algorithm | Used for |
|---|---|---|
| `enc` | AES-256-GCM | Sensitive fields at rest; bus payloads |
| `pseudo` | HMAC-SHA256 | Stable pseudonyms of users and IPs |
| `sign` | Ed25519 | Alerts, explanations, reports, audit anchors (public key at `/api/v1/keys/public`) |
| `model` | HMAC-SHA256 | Model artifact signatures |

Login data has its own keys, derived from the same master key for the whole installation: an ML-KEM-1024 and an
X25519 key pair, the name index key, and the AES-256-SIV and AES-256-GCM keys described under
[Login data](#login-data).

Encrypted values, signatures and licences are accepted only exactly as they were written. A change that Base64 itself
would ignore, such as the unused bits of the last character, is refused too.

Rotating the master key means re-encrypting accounts and fields and re-signing models. There is no
command for this yet, so plan it as a maintenance task. Keep old public keys so that old reports stay verifiable.

## Hardening checklist for production

- [ ] `environment: prod` (the default). Never pass `--dev`.
- [ ] Master key from a secret manager, with a backup held separately.
- [ ] TLS on the API, or at an ingress that is the only route to ALA. Set `api.trusted_proxies`.
- [ ] First administrator created straight after installation, so that the setup code is no longer valid.
- [ ] A second administrator, so that one can help when the other loses a password or phone.
- [ ] Everybody has the smallest role that fits, and two-factor sign-in where possible. No shared accounts. Use API tokens with only the `ingest` role
      for collectors, with an expiry (`--days`).
- [ ] Least-privilege SIEM credentials: a write-only token for outputs, read-only for connectors, and a third one for
      creating dashboards. The forms list the rights.
- [ ] Each cloud connection has its own identity with the rights from its form, and nothing else uses that key.
- [ ] Kafka with SASL_SSL; PostgreSQL with `sslmode=verify-full`.
- [ ] NetworkPolicy on (the Helm default): egress limited to the SIEMs, SMTP, bus, database, LLM endpoint and the
      clouds you connect.
- [ ] `llm.allow_remote: false` unless your data-protection review approves a remote model.
- [ ] Run `ala audit verify` on a schedule and alert when it fails.
- [ ] Keep dependencies patched: `pip-audit` in CI, and rebuild the image on base-image updates.

## Issues found and fixed during development

These were found by tests, review, bandit and pip-audit. They are recorded so reviewers can check
each fix. The issues found by the generated test suites are listed separately below.

| Issue | Fix | Test |
|---|---|---|
| Splunk connector skipped its own-index exclusion when a search already mentioned `index=` (e.g. `index=ala_windows`), so ALA could re-ingest its own alerts | Always append `NOT index="<own>"` for every output index | `test_connectors_never_read_back_alerts_from_renamed_output_indexes` |
| Behind a reverse proxy, every user shared one IP for lockouts and rate limits, and the audit log recorded only the proxy | `api.trusted_proxies` and right-to-left `X-Forwarded-For` parsing | `test_client_address_behind_trusted_proxies_only` |
| Two API pods appending to the audit log at the same moment could fork the hash chain | Unique `(chain, prev_hash)` index plus retry | `test_concurrent_audit_appends_cannot_fork_the_chain` (mutation-checked) |
| A correlator restart could create duplicate detections | Store lookup of open detections plus `dedupe_key` | `test_distributed.py` (mutation-checked) |
| Over-long attacker-controlled fields could abort PostgreSQL inserts (`value too long`), letting one log line drop a whole batch | Field clipping in the store | `test_postgres.py` (mutation-checked) |
| A model trained on one node could not be loaded on others, which tempted operators to copy files around | Signed artifacts stored in the database; the integrity check is unchanged | `test_models_load_on_nodes_without_the_artifact_file` |
| Health endpoint disclosed the exact version | Returns `{"status":"ok"}` only | `test_metrics_and_health` |
| Wazuh TCP syslog used octet-count framing, which Wazuh `remoted` does not parse | Newline framing | `test_wazuh_tcp_syslog_is_newline_framed` |
| Periodic jobs were implemented but never scheduled: breach-deadline reminders (a DPO could miss the CERT-In 6 h clock), the retention purge, e-mail digests (rate-limited alerts were never sent), and the alert-spool replay (alerts from a SIEM outage were never delivered) | `pipeline/maintenance.py`, run by every long-running process. Per-store jobs run behind a lease; the purge's last run is kept in the store | `test_breach_reminders_are_sent_once_across_pods`, `test_serve_background_loop_runs_housekeeping`, `test_retention_purge_runs_daily_once_per_store`, `test_maintenance_replays_spool_after_outage_without_losing_alerts` (mutation-checked) |
| An interrupted spool replay left a `.replaying` file that the next replay overwrote, losing those alerts; one torn line stopped the whole replay | Leftovers are merged; torn lines go to `<writer>.corrupt` | same spool test (mutation-checked) |
| Two single-node engines could share one database and double-process events | Engine lease in the store | `test_distributed.py` |
| `setuptools` 65.5 in the venv had known CVEs (pip-audit) | Upgraded to a fixed version | `pip-audit`: no known vulnerabilities |

### Found while building the console and the clients

| Issue | Fix | Test |
|---|---|---|
| **Auditors and read-only users could see real user names and IPs.** Masking was applied field by field, so names passed through in titles, explanations, signed alerts, the graph, the audit log, change records and assistant answers | `Redactor` in `security/masking.py`: every JSON response to a masked role passes through it, so a new endpoint is covered by default | `test_no_read_endpoint_shows_identities_to_masked_roles` reads every GET route |
| **Names typed in a question reached a remote LLM unmasked,** in the assistant and in "Ask" on an incident. Only names from evidence fields were replaced. Sample lines for a drafted parser were not masked at all | Known users are found in any text; parser samples get stand-in names and addresses | `test_remote_model_never_receives_identities`, `test_incident_questions_to_a_remote_model_are_masked` |
| **A stored credential could be stolen by an admin** by changing an integration's address and pressing Test: ALA then sent it to the new server | A new scheme, host or port needs the credentials again | `test_stored_credentials_are_never_sent_to_a_new_address` |
| Rollback conflicts listed an integration's encrypted credential blob | Conflicts use the same redaction as snapshots | `test_credentials_are_write_only_everywhere` |
| Switching on a second LLM, or rolling back to one, skipped the one-LLM rule | Checked on every path that enables one | `test_only_one_llm_can_be_switched_on` |
| An `http://` webhook could be saved but never delivered | Refused when saved | `test_a_webhook_the_writer_would_refuse_cannot_be_saved` |
| **Live streams outlived the session:** a signed-out, disabled or demoted user kept receiving detections for up to an hour | The session or token is checked again every 15 s, without counting as activity | `test_live_stream_ends_with_the_session` |
| Events that arrived as ECS documents lost the original time zone offset, which the SRS requires ALA to keep. The time itself was right. Found by comparing the Rust and Python parsers | `event.timezone` is kept | `test_fastpath_diff.py` |
| A shipped batch whose first line began with `[` was refused as bad JSON | The Rust, Go and Java clients send JSON arrays | `test_clients_e2e.py` |

### Found while adding sign-up, the logs-only gate and the injection rules

| Issue | Fix | Test |
|---|---|---|
| **An attacker could hide a log line from ALA** by including the text `ala_alert: `, for example as a username. Wazuh then labels the line as ALA's own alert, and ALA skipped it to avoid loops | A line is skipped only if it names a real ALA alert or carries a valid ALA signature | `test_gate.py`, `test_connectors.py` |
| **A locked account answered differently** from an unknown one, which told strangers that the username exists | One answer, after the same amount of work, for unknown, wrong, disabled and locked | `test_signing_in_does_not_reveal_who_has_an_account` |
| An organisation's admin could disable or demote a platform admin whose account is in the same organisation | Only platform admins can change platform admins | `test_an_ordinary_admin_cannot_change_a_platform_admin` |
| Two simultaneous requests with the setup code could both create a first administrator | The code is used up in one atomic step | `test_accounts.py`, `test_postgres.py` |
| `password1234567` passed the password policy | Common words, keyboard rows, years and repetitions no longer count | `test_accounts.py` |
| When several servers upgraded the same old database at once, one could fail to start | Every step accepts that another server got there first | `test_another_server_upgrading_at_the_same_moment`, `test_postgres.py` |
| Free text such as suppression reasons and verdict comments could hold names and was stored in the clear | Encrypted | `test_accounts.py` |
| Several checks accepted a trailing line break, because `$` in a regular expression allows one | The whole value must match | `test_gate.py`, `test_injection.py` |
| Invisible padding between words could carry an injection phrase past the filter | Padding is removed before matching | `test_injection.py` |

### Found while adding roles and the two-administrator limit

| Issue | Fix | Test |
|---|---|---|
| A general "update user" function could have given somebody the administrator role without taking one of the two places | It refuses roles and status; only `change_access` changes them | `test_roles.py` |
| Several servers opening the same older database at once could fail while creating the new tables | Creating them is repeated when another server got there first | `test_roles.py`, `test_postgres.py` |
| A wrong current password on the change-password page answered 401, which signed the person out of the console | 400, and the session stays | `test_roles.py` |
| Messages for one user stayed on the screen after signing out, so the next person at that computer could read them | Cleared together with the page | browser walkthrough |

### Found while adding clouds and SIEM content

| Issue | Fix | Test |
|---|---|---|
| Some community rules contain regular expressions that take very long on a crafted log line | They run on RE2, which has no such worst case; what RE2 cannot read is refused or limited | `test_rulepack.py`, `test_content.py` |
| Masked roles saw cloud identities (ARN, OCID) in clear | Treated like user names | `test_console_security.py` |
| Damaged Azure and Okta records could stop a parser | Every list and text from a record is checked first | `test_gen_parsers_fuzz.py` |
| Any line with a percent sign could be taken for a Cisco message, and then skipped other checks | Only real `%FACILITY-SEVERITY-CODE:` lines are | `test_cloud_logs.py`, `test_fastpath_diff.py` |
| An alert output named like a log index (`logs`, `main`) hid those logs from detection | Only ALA's own indexes are left out, by their whole name | `test_conflicts.py` |
| A finding made by a rule in Wazuh *and* by ALA counted twice and raised the score | Counted once | `test_conflicts.py` |
| Alerts of Elastic Security brought the same event in a second time, also for ALA's own alerts | Recognised by the origin that Kibana writes, never by what a log says | `test_conflicts.py` |
| Web firewall events without a user showed an address as a user name | They belong to the address | `test_conflicts.py` |

### Found while replaying a recorded attack and reading a local model's answers

| Issue | Fix | Test |
|---|---|---|
| **Passwords stayed readable in 52 of 84 common command lines**, such as `psexec -p`, `net use`, `curl -u` and `-AccountPassword (ConvertTo-SecureString "…")`. A remote model or a person with a masked role could have seen them | `security/redact.py` knows where programs expect a password, and the shapes of common tokens | `test_redact.py` |
| **One crafted log line could freeze the server.** The old filter took 6 seconds for 60,000 characters, and the time grew with the square of the length. ALA accepts lines of a million | Every pattern reads a limited stretch. 200,000 characters take about 0.2 seconds | `test_redact.py` |
| The same filter hid ordinary words: the alert "Password spray" reached the model as "Password \*\*\*" | Ordinary words stay. The names of all shipped rules and techniques are checked | `test_redact.py` |
| The Go agent and the Rust shipper masked with a smaller filter of their own. With `redact` switched on, 67 of 81 such command lines still left the computer with a readable password | Both have ALA's rules now. The tests compare what they send with ALA's own result, for 2,326 lines | `test_clients_e2e.py`, `test_fastpath_diff.py` |
| Signed and encrypted texts were still accepted with some other last characters, because decoders ignore unused bits. The content could not be changed this way | Only the exact text is accepted | `test_security.py`, `test_license.py`, `test_accounts.py` |
| A small language model could repeat itself until it was cut off, and after minutes the analyst got an unclear error | Every list and text in an answer has a limit. An answer that still does not end is explained | `test_llm.py` |

### Found by the generated test suites

The issues below were found by the generated suites (about 14,100 property, differential and fuzz
tests). Each row names the suite that now guards the fix; the rows marked (M) were confirmed by
putting the bug back and watching the suite fail.

| Issue | Fix | Suite |
|---|---|---|
| **SSRF bypass:** IPv4 hidden in IPv6 (NAT64 `64:ff9b::a9fe:a9fe`, 6to4 `2002:a9fe:a9fe::`, Teredo, `::a9fe:a9fe`) reached 169.254.169.254, loopback and RFC 1918, even with the metadata block on. Site-local, broadcast and 240/4 were also allowed | `embedded_ipv4()` and `check_address()` check every embedded address | `test_gen_security.py` (M) |
| **SSRF by DNS rebinding:** a webhook host was checked once at configuration; httpx resolved it again on every send | `pinned_transport()`: resolve, check and connect to the same address on every connection; TLS still verifies the host name | `test_gen_security.py` rebinding tests (M) |
| **Poison-pill log line:** a lone UTF-16 surrogate (legal in JSON as `"\ud800"`) crashed hashing, encryption, partitioning and the bus, failing a whole batch | Surrogates become U+FFFD at the schema boundary, in encryption, signing, pseudonyms, the bus and e-mail; IDs hash with `surrogatepass` | `test_gen_parsers_fuzz.py`, `test_gen_crypto_bus.py` |
| Parsers crashed on fields of an unexpected type (lists, objects, numbers where text was expected), on impossible dates and out-of-range epochs | One `ParseError` hierarchy (`TimeParseError` included); type-safe helpers in the parsers; `enforce_schema()` coerces or drops wrongly typed core fields and records what it dropped | `test_gen_parsers_fuzz.py` (M) |
| Sigma values ending in a backslash (`'\ADMIN$\'`, `'\Temp\'`, `'\CurrentVersion\Run\'`) never matched, silently disabling parts of the shipped service, mshta and run-key rules | Wildcard appending respects escape parity | `test_gen_sigma_diff.py` (M) |
| Prompt injection hidden with zero-width, fullwidth, look-alike, bidi or Unicode tag characters, or split by a newline, passed the LLM guard and the T1698 analytic | `match_variants()` de-obfuscates before matching; tag characters are stripped before any model sees the text | `test_gen_llm_guard.py` (M) |
| A short known value (for example a host called `cafe`) could rewrite part of another value's hex pseudonym, corrupting the masked prompt | Single-pass masking | `test_gen_llm_guard.py` (M) |
| Secret redaction missed `"password": "…"`, `X-Auth-Token: Bearer …`, URL passwords containing `@`, `net user <name> <password>` and `ConvertTo-SecureString` | Extended patterns | `test_gen_security.py` (M) |
| A NaN anomaly score crashed scoring; a NaN asset value added the full asset bonus; an external alert scored above 100 pushed scores past 100 | NaN is no evidence; scores and inputs are clamped | `test_gen_scoring.py` (M) |
| A detection's stored components did not always reproduce its score (the ML-only cap used the unrounded value) | Scores are computed from the rounded stored components; an auditor can recompute every score | `test_gen_scoring.py` |
| Pseudonyms used `lower()`, so `Straße`/`STRASSE` and final/medial sigma were different identities | `casefold()` | `test_gen_crypto_bus.py` |
| `decrypt` raised raw `ValueError`s on malformed tokens; `verify` raised on non-string signatures; the bus codec let decode errors escape and accepted tenant IDs that break its framing | Fail closed with `CryptoError` / `BusError` | `test_gen_crypto_bus.py` (M) |
| `verify_password` raised on a corrupt stored hash; `hash_password` raised on a surrogate | Corrupt hash is "no match"; passwords hash with `surrogatepass` | `test_gen_security.py` (M) |
| A pcapng file cut inside its section header raised `EOFError`; an absurd capture timestamp crashed the analyzer | Truncation ends the read; implausible timestamps count as malformed packets | `test_gen_pcap.py` (M) |
| E-mail custom header *names* allowed `:` and spaces; `safe_filename` allowed Windows device names (`CON`, `NUL`) | `header_name()`; device names are prefixed | `test_gen_security.py` |
| `to_iso` relied on `strftime("%Y")`, which glibc does not zero-pad below year 1000 (the Linux container); Snort's 3-digit years parsed as year 124 | Explicit formatting; 2- or 4-digit years only | `test_gen_time.py` |

The access-control matrix (now 2,065 tests) found no defect. Every route enforces exactly the RBAC
table, CSRF is required on every state-changing route, and the route-to-permission policy is now
pinned in `test_gen_api_matrix.py`, so a permission cannot be weakened unnoticed.

### Dependency advisory under watch

`pip-audit` reports **CVE-2026-92786** in lightgbm 4.7.0, the latest version; no fix has been
released. Crafted *text model files* can write out of bounds during SHAP prediction. Exposure in
ALA is limited:

- ALA's own training always uses scikit-learn. lightgbm is used only if code calls
  `ClassifierModel.train(..., backend="lightgbm")` through the Python API, and it is installed
  only with the optional `ml` extra;
- ALA loads only models it trained itself, and only after their SHA-256 + HMAC check.

Planting a crafted model therefore needs the master key, which already allows far more. The
default container image no longer includes the `ml` extra; build with `--build-arg
EXTRAS=ml,kafka,postgres,cloud` only if you need lightgbm. For a pip install, leave out `ml`
(`pip install -e ".[shap]"`). Upgrade lightgbm when a fixed release appears.

**Static analysis:** bandit finds 0 high and 0 medium issues, and 25 low ones, all reviewed. They
are `subprocess` use for tshark, dumpcap and the hardware check (argument lists only, no shell), ordinary
random numbers in the simulator and in retry delays, words such as "met" that bandit takes for passwords,
the `pickle` import discussed below, XML escaping helpers, two `assert` lines for the type checker, and one `try/except/pass` in the
command line. Three medium findings were reviewed as false positives and annotated:

- `pickle.loads`, which runs only after the HMAC check;
- two comparisons with the string `"0.0.0.0"`.

## Reporting a vulnerability

Please report privately to the maintainers rather than in a public issue. Include the version,
the configuration involved (without secrets) and the steps to reproduce.
