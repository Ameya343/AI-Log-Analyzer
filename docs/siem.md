# Dashboards and alerts in your SIEM

ALA can create its dashboards, alerts and detection rules directly in Splunk, Elastic, OpenSearch and Wazuh. You
see what will be written before it is written, and you can take it back.

## What ALA creates

| | Splunk | Elastic | OpenSearch | Wazuh |
|---|---|---|---|---|
| 5 dashboards | Dashboards (Simple XML) | Kibana dashboards | OpenSearch Dashboards | Wazuh dashboard |
| 3 alerts on ALA's findings | Scheduled searches | Elastic Security rules | Monitors | Monitors in the indexer |
| Detection rules on your raw logs | Scheduled searches | Elastic Security rules (EQL) | Monitors | Rules in the manager (Wazuh 4) |

**Dashboards:** *Overview*, *Clouds and cloud services*, *MITRE ATT&CK*, *Identity and access*, *Computers and
network*.

**Alerts:** high and critical incidents, critical alerts, and serious cloud alerts.

**Detection rules** are translated from ALA's rules. You choose the products, the lowest severity, where the rules
come from (ALA's own, community, yours) and how many. A rule that a SIEM cannot express exactly is left out, and the
preview says why. It is never installed in a form that means something else.

## Step by step

1. **Send alerts to the SIEM.** Under **Integrations**, add it in the group *Send alerts to*. Without this, the
   dashboards stay empty.
2. **Connect the SIEM's management side.** On the same page, choose it in the group *Create dashboards and alert rules
   in*. The form lists the least rights that are enough. Use a user of its own, not the one that sends alerts.
3. Open **SIEM dashboards**, tick what you want and choose **Preview**. Each object is marked *New*, *Update*,
   *Changed there*, *Up to date* or *Not ALA's*.
4. Read what it does, with pros and cons, tick the box and choose **Do this in** your SIEM. ALA takes a snapshot first.

You need the privilege `siem:deploy`. Administrators, SOC L3 and detection engineers have it.

**No connection wanted?** **Download as files** gives the same content as files, with instructions for importing it by hand.

## Changing and removing

- **Update:** open the page again and preview. Only what differs is written.
- **Undo:** roll the change back under **Change history**. Objects that existed before get their earlier content.
- **Remove:** *Remove everything ALA made here*. Do this **before** you delete the connection: the objects in the SIEM
  stay when the connection is gone.
- **Your own changes:** the preview marks an object that somebody edited in the SIEM as *Changed there*. If you go on,
  ALA's version replaces it and the snapshot keeps yours. Notifications you added to an
  Elastic rule or a monitor, and whether it is switched on, are kept.

ALA marks every object it makes and touches no others. If something with the same name belongs to somebody else, ALA
leaves it alone and tells you.

## So that nothing is reported twice

- **ALA's own alerts are never analysed again,** whatever their index is called, also when they come back inside an
  alert of Elastic Security.
- **Detection rules in the SIEM and ALA on the same logs** find the same things. Choose one place. The preview warns
  you when ALA already reads that SIEM. If you do run both on Wazuh, a finding that both made counts once in ALA, but
  the Wazuh alert itself still exists.
- **The packs in [../integrations](../integrations/README.md)** are the older way, by hand. If the Splunk app `ala` is
  installed and its searches are on, the preview says so: switch them off, or leave the alerts out here.
- **Two organisations in one SIEM** get separate names and see only their own alerts.

## Security

- ALA may call only a short list of addresses on each product: those for its own objects. No setting and no
  answer can make it call anything else.
- Rule text from outside is always written as text, never as a search command or a script.
- In Wazuh, enter *ALA's address as the manager sees it*. Otherwise a log line from any machine that contains
  `ala_alert:` could look like an alert from ALA in Wazuh.
- New Wazuh rules work after a restart of the manager. ALA restarts it only if you tick that box, and only after
  the manager has checked the new files.

## Limits you should know

- **Tested against stand-ins.** The content was checked against stand-in servers that follow each product's
  documentation, and each translated rule was compared with ALA's own engine. It was not run on a live
  Splunk, Elastic, OpenSearch or Wazuh. Try it on a test system first.
- **Wazuh 5** has no address for installing rule files. ALA creates dashboards and monitors there and gives you the
  Sigma rules as a download, to be added in the Wazuh dashboard.
- **Correlations** (many events together) work in ALA, not in the SIEM.
- **How long alerts are kept** is your decision. The retention policies are in [../integrations](../integrations/README.md).

## Licence of the community rules

Rules from SigmaHQ are under the Detection Rule License 1.1. ALA writes the author and the rule's ID into each object
it creates from them. Keep them there when you copy a rule.
