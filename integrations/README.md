# Integration packs

**The easier way:** ALA can create dashboards, alerts and rules in Splunk, Elastic, OpenSearch and Wazuh itself, from
the page **SIEM dashboards**. See [../docs/siem.md](../docs/siem.md). This folder is for installing by hand, for
retention policies, and for the Splunk index and field aliases.

If you do both, one part overlaps: the two scheduled searches of the Splunk app and the alerts that ALA creates report
the same incidents. Switch one of them off. The preview in ALA reminds you. Nothing else collides: the names differ, and
in Wazuh this folder uses the rule numbers 110000 to 110005 and ALA numbers from 111000 on.

This folder holds what you install on the SIEM side so that ALA's alerts land in the right place
and are easy to search. ALA itself needs only an `outputs:` entry (where it writes alerts) and,
optionally, a `connectors:` entry (where it reads logs). Both are shown in
[../deploy/ala.example.yaml](../deploy/ala.example.yaml).

Three rules apply to every pack:

- **Give ALA its own credentials, with the least access that works.** Use a write-only
  credential for alerts and a read-only one for log searches. Store them as secret references
  (`env:`, `file:`, `vault:`), never inline.
- **ALA never reads back its own alerts.** Every connector leaves them out automatically: Splunk searches get
  `NOT index="ala" NOT sourcetype="ala:alert"`, and Elastic, OpenSearch and Wazuh queries get a `must_not` on
  `ala-alerts*` and on `<your prefix>-<organisation>-*`. This holds even when you rename the indexes, also for
  outputs made in the console, so ALA cannot re-detect its own alerts in a loop.
- **ALA takes only logs.** A connector calls one search endpoint, and only for the log indexes you name.
  Anything in the answer that is not a log record is refused. See
  [../docs/security.md](../docs/security.md#only-logs-come-in).

## Splunk (`splunk/ala`)

The app holds the `ala:alert` sourcetype with CIM field aliases, and an `ala_alert` eventtype
tagged `alert`. It adds an `ala_index` macro, an overview dashboard, and saved searches for high and
critical incidents and critical detections. It also adds a `role_ala_reader` role and an `ala`
index kept for 400 days.

1. Copy `splunk/ala` to `$SPLUNK_HOME/etc/apps/ala` and restart Splunk. On Splunk Cloud, upload
   it as a private app. Then delete `default/indexes.conf` and create the `ala` index in the UI.
2. Create an HEC token (*Settings → Data inputs → HTTP Event Collector*):
   - Source type `ala:alert`, default index `ala`, allowed indexes `ala` only.
   - Turn on *Enable indexer acknowledgement* if your HEC tier supports it.
3. Configure ALA:
   ```yaml
   outputs:
     - {name: splunk, type: splunk_hec, url: "https://splunk.example.org:8088",
        token: "env:SPLUNK_HEC_TOKEN", index: ala, ca_file: /etc/ala/splunk-ca.pem}
   ```
4. To have ALA analyse logs that are already in Splunk, add a `splunk` connector with a search
   token whose role can read only the log indexes it needs.
5. If you use a different index, change the `ala_index` macro to match.
6. If you use Enterprise Security, uncomment the notable-event lines in
   `default/savedsearches.conf`.

Check: `` `ala_index` | stats count by severity `` should show the alerts after ALA's first
delivery.

## Wazuh (`wazuh/`)

ALA sends each alert to the Wazuh manager as one syslog line, `ala_alert: {json}`. The decoder
parses the JSON, and the rules raise Wazuh alerts at levels set by ALA's severity:

| Rule ID | Meaning | Wazuh level |
|---|---|---|
| 110000 | Base rule for any ALA alert (matches silently) | 0 |
| 110001 | Low | 3 |
| 110002 | Medium | 7 |
| 110003 | High | 10 |
| 110004 | Critical | 13 |
| 110005 | Critical *incident* (not just a single detection) | 14 |

ALA can also write the full alert document to the Wazuh indexer.

1. Copy the decoder and rule files to the manager:
   - `ala_decoders.xml` → `/var/ossec/etc/decoders/`
   - `ala_rules.xml` → `/var/ossec/etc/rules/`
   - Then fix the ownership: `chown wazuh:wazuh` on both files.
   - If 110000–110005 clash with your local rules, change the IDs in `ala_rules.xml`.
2. Add the `<remote>` block from `ossec_remote.conf` inside `<ossec_config>` in
   `/var/ossec/etc/ossec.conf`. Set `allowed-ips` to the address(es) ALA sends from. It must be
   set, so that no other host can inject fake ALA alerts.
   Also uncomment `<location>` in `ala_rules.xml` and enter ALA's address. The decoder recognises any line
   that contains `ala_alert: `, so without `<location>` a log line from another machine could raise a fake ALA
   alert in Wazuh. (ALA itself is not fooled: when it reads Wazuh alerts back, it checks that an "ALA alert" is
   really one of its own.)
3. Restart the manager (`systemctl restart wazuh-manager`). Test with
   `/var/ossec/bin/wazuh-logtest` by pasting a line from ALA's file output, prefixed with
   `ala_alert: `.
4. Configure ALA (TCP is preferred: lines are newline-framed and nothing is lost silently):
   ```yaml
   outputs:
     - name: wazuh
       type: wazuh
       url: https://wazuh-indexer.example.org:9200     # optional: full documents in the indexer
       username: ala_writer
       password: env:WAZUH_INDEXER_PASSWORD
       options: {syslog_host: wazuh-manager.example.org, syslog_port: 514, syslog_protocol: tcp}
   ```

## Elastic (`elastic/`)

These files are the index template (`dynamic: false`, so attacker-controlled fields cannot blow
up the mapping), an ILM policy (hot → warm at 45 days → delete at 400 days) and Kibana saved
objects (a data view plus three saved searches). ALA writes to `ala-alerts-<tenant>-<yyyy.mm>`.

```bash
ES=https://es.example.org:9200
AUTH="Authorization: ApiKey $ES_ADMIN_KEY"     # an admin key, used once for setup
curl -fsS -X PUT "$ES/_ilm/policy/ala-alerts"        -H "$AUTH" -H 'Content-Type: application/json' --data-binary @elastic/ala-alerts-ilm.json
curl -fsS -X PUT "$ES/_index_template/ala-alerts"    -H "$AUTH" -H 'Content-Type: application/json' --data-binary @elastic/ala-alerts-template.json
# Kibana: Stack Management → Saved objects → Import, or:
curl -fsS -X POST "https://kibana.example.org:5601/api/saved_objects/_import?overwrite=true" \
     -H "$AUTH" -H 'kbn-xsrf: true' --form file=@elastic/kibana-saved-objects.ndjson
```

Give ALA a writer key that can only index into `ala-alerts-*`:

```json
POST /_security/api_key
{"name": "ala-writer",
 "role_descriptors": {"ala_writer": {"indices": [
   {"names": ["ala-alerts-*"], "privileges": ["create_doc", "create_index", "auto_configure"]}]}}}
```

Then configure ALA with `{name: elastic, type: elastic, url: ..., token: env:ELASTIC_API_KEY, index: ala-alerts}`.

## OpenSearch (`opensearch/`)

This pack has the same template without the ILM setting, plus an ISM policy that deletes indexes
after 400 days. The policy attaches to new `ala-alerts-*` indexes through its `ism_template`.

```bash
OS=https://opensearch.example.org:9200
curl -fsS -u "$OS_ADMIN" -X PUT "$OS/_plugins/_ism/policies/ala-alerts" -H 'Content-Type: application/json' --data-binary @opensearch/ala-alerts-ism.json
curl -fsS -u "$OS_ADMIN" -X PUT "$OS/_index_template/ala-alerts"       -H 'Content-Type: application/json' --data-binary @opensearch/ala-alerts-template.json
```

Create an internal user for ALA whose role has `create_index` and `index` on `ala-alerts-*`
only. Then use `type: opensearch` with `username` and `password` in the ALA output.

## Wireshark (`wireshark/ala_colorfilters`)

These are colouring rules for the traffic patterns ALA cares about:

- cleartext credentials
- ARP spoofing
- Kerberos RC4
- ICMP redirects
- SYN scans
- admin ports
- NXDOMAIN bursts
- long DNS names
- TLS without SNI
- LLMNR/NBNS

To use them, create a profile (*Edit → Configuration Profiles → New*, for example "ALA"). Then
copy `ala_colorfilters` into that profile's folder under the name `colorfilters`:

- Windows: `%APPDATA%\Wireshark\profiles\ALA\colorfilters`
- Linux/macOS: `~/.config/wireshark/profiles/ALA/colorfilters`

Or import the file with *View → Coloring Rules → Import*.

ALA also generates per-incident colouring rules and display filters. In the UI, open an incident
and use *Wireshark*, or call `GET /api/v1/incidents/{id}/wireshark`. These highlight that
incident's hosts on top of the generic rules.

## What has been verified

| Pack | Checked offline | Not yet run against a live instance |
|---|---|---|
| Splunk app | .conf syntax; the dashboard XML parses; the search macros match the HEC output's index and sourcetype | Install on Splunk Enterprise or Splunk Cloud |
| Wazuh | XML parses; rule IDs and levels; the TCP output is newline-framed, which is what `remoted` expects for syslog | `wazuh-logtest` on a real manager |
| Elastic | All 45 alert documents from the simulated organisation validate against the template mapping | `PUT` against a live cluster; Kibana import |
| OpenSearch | Same mapping as Elastic; JSON validity | ISM on a live cluster |
| Dashboards, alerts and rules that ALA creates | Every call against stand-in servers for Splunk, Kibana, OpenSearch and the Wazuh manager; every converted rule compared with ALA's own engine on sample events | Any live SIEM |
| Wireshark | All 10 filters compile in tshark 4.6. On the simulated capture, the cleartext-credential, ARP and admin-port rules match packets | |
