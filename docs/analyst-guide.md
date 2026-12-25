# Analyst guide

This guide is for SOC analysts using ALA day to day. It follows the menu of the web console.

## The idea in one paragraph

ALA turns many raw alerts into a few **incidents**. An incident groups detections that share a
user, host or IP within a time window, and orders them along the ATT&CK kill chain. For every
score, ALA shows **why**: which rule fields matched, which behaviour was unusual and by how much,
and which events are the evidence. Start with the highest-severity incidents, read the
explanation, check the evidence and the graph, and record a verdict. Your verdicts train the
models.

## Ask the orchestrator

The **Orchestrator** tab shows the pipeline live and answers questions such as *what should I look at
first?*, an incident ID, `user:alice` or `T1110`. If it suggests an action, read the reason, pros and
cons, tick the box and apply it. You can undo it later under **Change history**. Details are in
[console.md](console.md).

An AI model can be misled by text that an attacker wrote into a log. Compare its answer with the **Checked by
ALA** table below it, which comes from ALA's own records. If they disagree, trust the table and look at the
incident yourself.

No account yet? Ask an administrator of your organisation. You get a temporary password and choose your own at the
first sign-in.

## What your role lets you do

The menu shows the pages of your role, and **My account** says what it allows. Some limits you will meet:

- **Severity.** SOC L1 closes incidents up to medium and L2 up to high. Above that, the buttons are switched off.
  Look into the incident, then use **Assign to** to pass it on.
- **Suppressions.** L1 cannot add any, and L2 for at most 7 days.
- **Original log lines** and Wireshark filters start at L2.

## Incidents (start here)

- Incidents are sorted by severity and score:
  - **critical** ≥ 90
  - **high** 70–89
  - **medium** 40–69
  - **low** < 40

  Below 40 nothing is alerted, but low incidents stay visible for hunting.
- Opening an incident shows:
  - **Summary and kill chain:** the stages observed, in order. For example, *Credential Access →
    Lateral Movement → Exfiltration* scores higher than the same three stages in random order. Stages that came in
    the usual order have a red outline.
  - **Score breakdown:** how much of the score comes from detections, kill-chain progress and
    asset criticality.
  - **Detections:** each with its rule, ATT&CK technique and its own explanation.
  - **Evidence events:** the raw events behind each detection. Encoded PowerShell is decoded for
    you in `ala.decoded_command`.
  - **Graph:** the hosts, users and IPs involved, and how the attack moved. For an attack over the web it shows which
    web servers the address sent requests to, and how many were recorded.
  - **Wireshark:** a display filter and colouring rules for this incident's hosts. Paste the
    filter into Wireshark, or import the rules, to jump straight to the packets.
  - **AI assistant** (if enabled): *Summarise* gives a draft summary, likely verdict and next
    steps. *Ask* answers a question about this incident's evidence. Treat both as a colleague's
    suggestion. *Based on* names the alerts and events the model used: choose one to check it. Take search
    queries from *Search in your SIEM or Wireshark*. ALA warns you when a model wrote one itself.
- **Status and assignee:** an incident is open or closed. Assign it to yourself when you start
  work, so colleagues do not duplicate effort.
- **Verdict:** *Real attack*, *False alarm* or *Harmless activity* (real activity, but authorised, such as a
  penetration test or an admin script). The API calls them `true_positive`, `false_positive` and
  `benign_true_positive`. Verdicts are audited and feed model retraining.
- **Declare breach** (incident responder, L3, manager and administrator): starts the regulatory clocks and notifies the CISO/DPO. See
  [compliance.md](compliance.md).

## Reading an explanation

This one is from `ala demo --train`:

> **Successful logon right after repeated failures** (score 99, critical, address 203.0.113.50)
>
> Matched Successful logon right after repeated failures: failed sign-ins from this address in 5 minutes: 24
> (limit 5); event.outcome is success; user.name is svc_backup. Flagged mainly because 96% of logons from this IP
> failed, 24 failed logins came from 203.0.113.50 in 5 minutes and the source address is on the internet.
>
> | Model reasons | Value | Effect on the score |
> |---|---|---|
> | share of failed logons from this IP (1 h) | 0.96 | raises +11.8 |
> | failed logins from this IP in 5 minutes | 24 | raises +7.5 |
> | source is on the internet | yes | raises +3.0 |
> | first time this IP was seen | no | lowers −0.2 |

- **Matched** is certain: a rule found exactly this. The brackets give the limit of the rule.
- **Flagged mainly because** gives the reasons of a model, the strongest first. The bars below the text show how far
  each one moved the score. A model judges combinations of signs, so now and then a sign that looks harmless counts
  against somebody, or the other way round.

ALA comes without an active model. Until an administrator approves one, every alert comes from a rule, so a model
trained on someone else's data cannot wake you at 3 a.m. An approved model can raise an alert on its own when it is
sure. Weaker signals stay at a score of 39 or lower: they can support an open incident, but alert nobody.

## Detections

This is the flat list of detections, for hunting. You can search it by technique, entity or rule and filter it
by severity. A false-positive verdict here closes the detection. Its
incident keeps the score it was given until the incident is next updated. Close the incident
yourself if it no longer holds.

## Graph

The whole environment as a graph: hosts, users, IPs, networks, IDS sensors and cloud identities. It opens with
suspicious entities and what they touch. Choose another view to see normal systems too, and choose a mark for its
details and connections.

| Colour or line | Meaning |
|---|---|
| Red, *has alerts* | The entity is part of a detection |
| Yellow, *close to alerts* | Risk spreads to it from entities with alerts |
| Blue, *seen for the first time* | New in the last days |
| Grey, *normal* | Seen before; shown so you can tell normal from abnormal |
| Dashed blue line | A new connection between entities that are not new themselves |

**Possible ways to critical systems** show how an alerted entity could reach critical assets through relationships
already observed (logons, admin-port connections). Use them to decide what to isolate first.

## ATT&CK coverage

This page shows coverage by tactic and technique: what the enabled rules and models can detect,
and what has actually fired. Choose a technique to see its rules, what fired, and MITRE's advice on what to look for
in the logs. *Not in your logs* marks techniques that happen before an attacker reaches you, such as buying a domain.
Export it as an ATT&CK Navigator layer to share coverage gaps with
detection engineers.

## Cloud alerts

A cloud alert names the vendor, the account, the region and the identity. Three questions settle most of them:

1. **Is it a person or a program?** A key used by a program from a new address is more serious than an administrator at
   the console.
2. **What changed?** Look for new keys, new rights, logging switched off, and anything opened to the internet.
3. **What did the same identity do in the other clouds?** The incident shows it when ALA reads them too.

A key that leaked must be disabled at the vendor. Closing the incident in ALA does not do that.

## Log sources

This page shows when each source last sent something, how much could not be read, and what ALA refused because it
was not a log. A source that stops sending looks exactly like a quiet day,
so check this view at the start of each shift.

## Suppressions

Use these for known benign patterns, such as a vulnerability scanner or a backup job. Keep them
narrow: by rule or technique *and* entity, with a reason. Each suppression expires, at the latest after the
number of days your role allows. Every suppression is audited and
appears in compliance reports, so avoid broad ones.

## Tips

- Triage by incident, not by detection. Ten detections on one host are usually one story.
- When unsure, choose *Harmless activity* rather than *False alarm*. That
  teaches the model that the activity is real but allowed, not that the rule is wrong.
- When the AI assistant says something surprising, open the cited event IDs before acting.
- Continue in your SIEM: *Search in your SIEM or Wireshark*, on an incident and under each alert, has queries for Splunk,
  Elastic and Wazuh to paste into the search bar. Those for Splunk and Elastic already cover the time from 15 minutes
  before the first event to 15 minutes after the last one.
- Continue with packets: the same place has a Wireshark filter if the events name addresses. ALA's own pcap analysis
  also flags ARP and DNS spoofing and cleartext logins that logs cannot show.
