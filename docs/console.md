# The console: users, roles, orchestrator, integrations, attack patterns and change history

The web console talks directly to the running orchestrator. You can ask it questions, connect it to
other systems, teach it new attack patterns, and undo any change made from it. Nothing here needs a
restart or a config file.

Open it at the address `ala serve` prints. Every page also has an API under `/api/v1`, with the same
permissions.

The menu shows only the pages your role includes. The button next to your name switches between a light page, a
dark page and the setting of your system. The console also works on a phone.

## Users and passwords

**The first administrator.** While no account exists, `ala serve` shows a setup code in its terminal or
container log, and `ala user setup-code` prints it again. The sign-in page asks for this code, so that a
stranger who finds a new server first cannot take it over. The code stops working once an account exists.

**Everyone else** gets an account from an administrator:

1. Under **Users**, choose **Add user**, and enter a username and a role.
2. ALA shows a temporary password, once. Give it to the person directly or over the phone.
3. At the first sign-in the person chooses their own password. If the role needs it, they also set up
   two-factor sign-in. Until then, nothing else opens.

A temporary password stops working after 7 days. On the same page an administrator can change a role, disable
an account, or **Reset** it when somebody forgot the password or lost the phone. A reset or a disabled account
signs the person out everywhere. A new role counts from the next click.

**At most two administrators.** An organisation always has one or two administrators. ALA refuses a third, and it
also refuses to demote or disable the last one. To hand over, give one administrator another role first. A
disabled administrator does not count. If a database from an earlier version has more than two, they keep
working, but no new one can be added until fewer than two are left.

- Usernames are not case-sensitive: `Alice` and `alice` are the same account.
- Passwords need at least 12 characters. Common words, keyboard rows, years and repetitions don't count, so
  `password1234567` is refused.
- A failed sign-in gives one answer for a wrong name, a wrong password and a locked account. An account is
  locked for 15 minutes after 5 wrong passwords.

**Requests for an account** are off by default. With `security.signup: approval`, the sign-in page also offers
**Ask for an account**. A request appears under **Users**, where an administrator checks with the person, chooses
a role and approves or rejects it. ALA does not verify the e-mail address. The page gives the same answer whether
or not a name or address exists; if somebody says their request never arrived, look for
`account.request_ignored` in the audit log. Requests nobody decides on are deleted after 14 days.

How this data is stored is described in [security.md](security.md#login-data).

### Two-factor sign-in with Google Authenticator

Administrators, incident responders, SOC L3, detection engineers and SOC managers need a one-time code at every
sign-in. Everybody else can switch it on under **My account**. ALA shows the setup page after the first sign-in:

1. Open Google Authenticator on your phone. Any other app for time-based codes works too.
2. Tap **+**, then **Scan a QR code**, and scan the code on the page. The app adds an entry named *ALA*.
3. Enter the 6-digit code from the app, with or without the space.

If you can't scan the code, open **Can't scan it?** and type the key into the app by hand.

- Each time the setup page loads, it makes a new key. If you reload it before you finish, delete the old entry
  in the app and scan again.
- If a correct-looking code is refused, let the phone set its clock automatically. The codes depend on the time.
- Treat the QR code like a password: whoever has a picture of it can create the same codes. ALA draws it
  itself, sends it to no other service, and never shows it again after setup.

## Roles

A role has two parts. **Privileges** say what it may do. **Rules** limit how: the highest severity it may close,
for how many days it may suppress alerts, whether it sees real names, whether it needs two-factor sign-in, and how
soon an idle session ends.

| Built-in role | For | Closes up to | Suppresses for |
|---|---|---|---|
| Administrator (at most 2) | Users, roles, integrations, settings and everything analysts can do | critical | 365 days |
| Incident Responder | Incidents of any severity, breaches and their notification tasks | critical | 14 days |
| SOC Analyst L1 | First look at new alerts | medium | no |
| SOC Analyst L2 | Investigation with original log lines | high | 7 days |
| SOC Analyst L3 | Also breaches and detection rules | critical | 30 days |
| Threat Hunter | Searching all events and relationships; changes nothing | none | no |
| Detection Engineer | Detection rules and models | none | 30 days |
| SOC Manager | Every incident, reports, audit trail and the user list | critical | no |
| Security Analyst | One role for small teams without levels | critical | 30 days |
| Auditor | Reports, audit trail and evidence, with made-up names | none | no |
| Viewer | Incidents and dashboards, with made-up names | none | no |

*Platform Administrator* exists on servers shared by several organisations. *Log shipper* and *Monitoring* are for
API tokens only.

"Closes" includes every other way to clear something: calling it a false alarm or harmless, and rolling back to
such a state. An analyst who may not close an incident can still work on it and assign it to a colleague.

**Your own roles.** Built-in roles cannot be changed, so they mean the same everywhere. Under **Roles**, an
administrator chooses **New role**, or **Copy** on a built-in one, and ticks privileges and rules. ALA adds what a
privilege needs, and a role with made-up names cannot include original log lines. Creating users and roles can't be
given away: no custom role and no API token can hold those privileges, and the server refuses them even if somebody
writes them into the database. A change to a role counts from its users' next click. A role that is in use can't be
deleted.

## Overview, incidents and graph

**Overview** is the first page: open incidents, alerts per day, what to look at first, and whether ALA itself is
well. Point at a day for its numbers, or choose **Show as table**.

**Graph** opens with suspicious entities and what they touch. Choose another view to add normal systems or
everything. Choose a mark to see what it is and what it is connected to.

## Orchestrator

One side of the page shows the pipeline live: events, rules, open incidents, integrations, endpoint
agents and the audit chain. New detections and incidents appear as they happen.

Below it you can ask questions, for example:

- `what should I look at first?`
- `tell me about inc-20261126-f0b5549a`
- `user:alice`, `host:srv-db` or `ip:10.0.0.5`
- `T1110` or `ATT&CK gaps for lateral movement`
- `pipeline health`, `active suppressions`, `recent changes`

**With or without an LLM.** Without one, the orchestrator answers these from built-in queries. With
one connected, you can ask in your own words. The model can call only read-only tools, and only the
ones you have permission for. Every answer lists the tools it used, and references to objects no tool
returned are removed.

**Do not trust the model's wording alone.** Attackers can write text into logs to mislead an AI model. Three
things on the page do not come from the model:

- **Checked by ALA** is a table with the real severity, status and score of the incidents in the answer, read
  from ALA's own records. If the model says "harmless" and the table says "critical", believe the table.
- **Open high-severity incidents in this data that the answer does not mention** are listed below it.
- **A warning** appears when the data contained text that looks like instructions to an AI, when ALA held
  back a suggestion, or when the model wrote a search query itself. ALA's own, exact queries are on the page of
  every incident.

### Suggested actions

The assistant cannot change anything. When a change would help, it adds a suggestion card with:

- **Reason:** why it is suggested and the evidence behind it;
- **Pros and cons:** those of this case, plus the known ones for this kind of action;
- **Effect and risk;**
- **Snapshot:** which objects are saved before the change;
- **a checkbox** to confirm you have read this. The Apply button stays off until you tick it, and the
  server refuses the request without it.

**Suggestions that would hide something** follow a stricter rule. Closing an incident, marking something
harmless, suppressing an alert or switching off a rule is suggested only if verdicts that people already gave
support it: for example, at least three harmless verdicts for the same rule on the same entity, and none that
say otherwise. A suggested suppression covers one entity and one rule for at most 7 days. When the model
proposes something without that support, ALA withholds it and says what is missing. You can still make the
change by hand.

Only the person who asked can apply a suggestion, once, within 24 hours, and only if they could make
that change by hand. The assistant can suggest incident status, owner and verdict, detection
verdicts, suppressions and rule switches. It can never suggest declaring a breach, or changing
users, roles or integrations.

## Change history and rollback

Every change to incidents, verdicts, suppressions, rules, patterns and integrations is recorded,
whether it came from the assistant or was made by hand. A record holds:

- who made it, when, and from where (by hand, assistant or rollback);
- the reason, pros and cons shown at the time, and that the box was ticked;
- a snapshot of each object **before** and **after**, with SHA-256 hashes;
- an Ed25519 signature over the whole record, and an entry in the hash-chained audit log.

**Roll back** restores the fields that the change touched, and nothing else. It refuses if:

- somebody changed the same fields later. Roll back the later change first; nothing is overwritten
  silently;
- the record's signature or hashes do not verify, because the record may have been tampered with;
- it was already rolled back.

A rollback is a change too, so it is recorded and can itself be undone.

**Export** downloads the record with both snapshots, the public key and the related audit entries as
one JSON file for an investigation or an auditor.

**What a rollback cannot do:** recall an alert or e-mail that was already sent, or bring back
detections that were never raised while a suppression was active.

## Integrations

| Group | Kinds |
|---|---|
| LLMs | Ollama, any OpenAI-compatible server (LM Studio, llama.cpp, vLLM), Claude |
| Alerts out | Splunk HEC, Elasticsearch, OpenSearch, Wazuh, webhook (any API) |
| Logs in | Splunk, Elasticsearch, OpenSearch, Wazuh |
| Clouds | AWS, Azure with Entra ID and Microsoft 365, Google Cloud, Google Workspace, Oracle Cloud, Alibaba Cloud, IBM Cloud, Okta, GitHub. See [cloud.md](cloud.md) |
| Dashboards and alert rules in | Splunk, Elastic (Kibana), OpenSearch, Wazuh. See [siem.md](siem.md) |

Pick a kind, fill in the form, save, then press **Test**. The test makes a real connection and shows
the result.

- **Credentials are write-only.** They are encrypted with your organisation's key and never shown
  again, not even in snapshots or exports.
- **Changing the address needs the credentials again.** Stored credentials are sent only to the
  server they were entered for.
- **Addresses are checked** on every connection, so an integration cannot reach cloud metadata
  services. In multi-tenant mode, private addresses are refused too.
- **`http://`** is accepted for private addresses only. Webhooks always need `https://`.
- **Only logs come in.** A "logs in" connection can search log indexes and nothing else. ALA refuses Splunk
  searches with commands (`|`), subsearches or macros, every-index patterns such as `*`, and system indexes.
  In the answers it keeps only log records. **Log sources** shows what was refused, and why, under *Refused: not
  logs*. See [security.md](security.md#only-logs-come-in).
- **One LLM** can be active per organisation. A model outside your network needs an extra
  confirmation, and users and IPs are replaced with pseudonyms before anything is sent.

For a cloud, **Test** checks every log you ticked and names the ones that cannot be read, usually because a right is
missing. The form shows the steps on the other side and the least rights that are enough.

To check that a webhook really comes from ALA, see
[../clients/java/ala-sdk/README.md](../clients/java/ala-sdk/README.md).

## SIEM dashboards

On this page ALA creates dashboards, alerts and detection rules inside your SIEM. It shows a preview first, takes a
snapshot, and can undo or remove what it made. [siem.md](siem.md) explains it step by step.

## Detection rules

This page lists every rule ALA uses: its own, the community rules from SigmaHQ and yours. Search by name, technique or
product. A rule's page shows the rule text, its author and licence, what usually causes a false alarm, and its translation
for each SIEM.

- **Switch a rule off** for your organisation when it does not fit. Your role must allow it, and it can be undone.
- Some community rules are only useful together with others, or are known to match normal work in many places. ALA
  lowers their level, so that they support other findings instead of raising an alert alone, and the page says so.
- A newer SigmaHQ release can be loaded with `ala rules import-sigma sigma_all_rules.zip`. Running servers pick it up by
  themselves.

## Attack patterns and MITRE ATT&CK

An attack pattern is a [Sigma](https://sigmahq.io) rule or correlation that belongs to your
organisation. Paste one from the community, write your own, or describe the attack and let the LLM
draft it.

1. **Check** validates the rule, shows its ATT&CK techniques, and translates it for Splunk, Elastic,
   OpenSearch and Wazuh.
2. **Dry run** tests it against your stored events and warns if it is too broad. It reads the original lines again, so it
   sees the same fields as the live rule.
3. **Save** as a draft, or enable it. It is live within seconds, on every ALA process.

A draft from the LLM goes through the same check and is never saved for you.

New ATT&CK releases can be downloaded from MITRE or uploaded on the ATT&CK page. Rules are then mapped
to the new release. In multi-tenant mode a platform admin does this, because the release is shared.

## Endpoint agents

Machines that run [ala-agent](../clients/go/ala-agent/README.md) appear on the Integrations page with
their files, volume and problems. An agent is *late* after two missed heartbeats and *silent* after
five. A silent agent can mean a crashed machine or an attacker who stopped it, so look into it.

## Masked roles

Auditors, viewers and custom roles with the *Hide real names* rule see pseudonyms such as `user_e9228fc5efa243ba` instead of user names and
IP addresses, on every page. The same person always gets the same pseudonym, so patterns stay
visible. ALA's own operators stay readable, because an audit trail must show who did what.

Shared accounts and everyday words such as `root` or `admin` stay readable inside rule titles. A name
that ALA has never seen as a user, typed into a free-text note, cannot be recognised and is shown as
written.
