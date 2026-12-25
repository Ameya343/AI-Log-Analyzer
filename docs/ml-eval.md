# ML evaluation, the live console, and SIEM dashboards

This document covers three things people usually ask about AI Log Analyzer (ALA):

1. **How good is the machine learning?** — measured recall / FPR / precision, how to reproduce it, and an honest reading of the numbers.
2. **What does the console actually show during an attack?** There is a video.
3. **Can it build dashboards in Splunk, Elastic, OpenSearch, Wazuh?** — yes; how.

> **One disclaimer that applies to every number here:** the ML figures come from ALA's **synthetic attack simulator**, evaluated on a held-out *simulated* organisation. They prove the training/eval pipeline works and show the precision/recall tradeoff. **They are not a claim about real-world performance**, which would be lower and noisier.

---

## 1. The detection models

ALA's detection path is **Sigma rules + correlation + two classical ML models** (no deep learning, no LLM — the LLM is only an optional analyst assistant). The two models, trained **per entity-family** (auth_src, auth_user, cloud, dns_domain, dns_host, host, iam, network, process):

| Model | Library | Job | Targets |
|---|---|---|---|
| **Gradient Boosting classifier** | `sklearn.ensemble.GradientBoostingClassifier` (optional LightGBM backend) | supervised scoring | **known** (labelled) attacks |
| **Isolation Forest** | `sklearn.ensemble.IsolationForest` (100 trees) | unsupervised anomaly detection | **unknown** / novel deviations |

Source: [`src/ala/detect/ml.py`](../src/ala/detect/ml.py). Training/eval harness: [`src/ala/feedback/training.py`](../src/ala/feedback/training.py).

---

## 2. Reproducing the evaluation

```bash
# from the repository root, in the project venv
.venv/Scripts/python scripts/ml_eval.py      # Windows
.venv/bin/python     scripts/ml_eval.py      # Linux/macOS
```

It trains on simulated orgs (seeds 11, 12, 13) and evaluates on a **held-out, different** simulated org (seed 21) — a replay split, never a random split, so the test attacks are genuinely unseen instances. Runtime: ~1–3 minutes on CPU.

---

## 3. Results

### Supervised classifier — KNOWN (labelled) attacks

| Family | Recall | FPR | Precision | TP/FP/FN/TN | Positives |
|---|---|---|---|---|---|
| auth_src | 100.0% | 0.4% | 97.8% | 44/1/0/255 | 44 |
| auth_user | 80.0% | 0.0% | 100.0% | 4/0/1/402 | 5 ⚠️ |
| cloud | 94.7% | 0.4% | 85.7% | 18/3/1/792 | 19 |
| dns_domain | 100.0% | 0.0% | 100.0% | 93/0/0/1080 | 93 |
| dns_host | 100.0% | 0.0% | 100.0% | 32/0/0/1141 | 32 |
| network | 100.0% | 0.0% | 100.0% | 165/0/0/1430 | 165 |
| process | 100.0% | 0.0% | 100.0% | 2/0/0/738 | 2 ⚠️ |
| **macro-avg** | **96.4%** | **0.1%** | **97.6%** | | |

### Anomaly / Isolation Forest — UNKNOWN (novel) attacks

Reported at the model's **operating points**, not a generic 0.5 cutoff (see §4):

| Family | Recall @q95 | Precision @q95 | Recall @q99 | Precision @q99 | Positives |
|---|---|---|---|---|---|
| auth_src | 100.0% | 66.7% | 95.5% | 71.2% | 44 |
| auth_user | 60.0% | 9.7% | 0.0% | 0.0% | 5 ⚠️ |
| cloud | 73.7% | 40.0% | 47.4% | 60.0% | 19 |
| dns_domain | 96.8% | 65.7% | 60.2% | 72.7% | 93 |
| dns_host | 96.9% | 43.1% | 96.9% | 43.1% | 32 |
| network | 100.0% | 70.5% | 89.1% | 83.5% | 165 |
| process | 100.0% | 5.3% | 50.0% | 12.5% | 2 ⚠️ |
| **macro-avg** | **89.6%** | **43.0%** | **62.7%** | **49.0%** | |

---

## 4. How to read these numbers (read before quoting any of them)

**Accuracy is deliberately not reported.** Security data is ~98–99% benign, so a model that flags nothing scores ~99% "accuracy" and is useless. The right metrics are recall (catch rate), FPR, and precision — which is what ALA uses.

**The supervised 96% recall is partly optimistic.** The classifier was trained on these attack families and tested on more instances of the same families (different org, but same generators). It proves the pipeline detects *known* patterns well; it does **not** prove it catches brand-new known-attack variants.

**Anomaly precision and the q95/q99 operating points.** The Isolation Forest's calibrated score is 0 below the benign 95th percentile (q95) and rises from there. Its **operating point is q95** ("flag as unusual"), where it corroborates rules — not a standalone 0.5 cutoff. A stricter q99 point trades recall for precision. Two honest consequences:

- **Precision is base-rate limited.** With, say, 19 `cloud` attacks among 814 events, even a few false positives cap precision. That is *why* ALA treats the anomaly score as **one weighted signal alongside Sigma + correlation**, never as the verdict.
- **Small-positive families are statistically noisy.** `process` (2 positives) and `auth_user` (5 positives) swing wildly on a single event — treat them as directional, not precise. Only network / dns / auth_src / cloud have enough positives to trust.

**Why `cloud`/`auth_user` precision was "0%" in an earlier cut, and now isn't.** An earlier run measured anomaly precision at a fixed calibrated-score threshold of 0.5. For families whose attacks are *subtle* (they score above q95 but below 0.5), that cutoff produced `tp=0` while a couple of benign outliers crossed it — i.e. 0% precision as a **threshold artifact**, not a broken model. Measuring at the real operating point (q95) fixed it: `cloud` 0%→40%, `auth_user` 0%→9.7%; q99 pushes `cloud` to 60% by trading recall. The code change is in [`training.py`](../src/ala/feedback/training.py) (`evaluate()` now reports `precision_above_q95` / `_q99`). `auth_user` stays low (9.7%) because 5 attacks in 407 events is a hard base-rate floor — the honest answer there is "detectable, low precision, needs rule/correlation corroboration," not a number to brag about.

**Interview-safe phrasing:**
> "On a held-out synthetic eval the supervised model hit ~96% recall at ~0.1% FPR on known patterns; the Isolation Forest caught ~90% of novel anomalies at its q95 operating point. Anomaly precision is base-rate limited on rare event classes, which is why the design uses the ML score as one weighted signal alongside Sigma rules and correlation, not as the verdict."

---

## 5. What the console shows during an attack

**Watch it: [ala-tutorial.mp4](ala-tutorial.mp4)** (3 minutes 55 seconds, with narration and captions). It was filmed on the real console, with the incident from the lab exercise.

In that exercise, a made-up streaming site was attacked on purpose while ALA read its logs. The film shows the recorded logs of that day, 26,848 lines, read again by a new ALA with the default detection settings and only the rules it ships with. Two-factor sign-in was switched off for the filming. No ML model was active (**Log sources** says "Active models: none"), so every alert below came from rules and correlation.

**What changed since the exercise.** During the exercise ALA raised five kinds of alert, but three of them came from rules written for this one site: the password guessing, the refused administration page and the account list. Two of those rules were added only after the first attack run, because ALA had missed the steps. ALA's own rules now find these steps without knowing the site's addresses. They also find a sign-in that works after many refusals, and an administration page that opens after it was refused. The same logs now give 15 alerts in two incidents, one for each attacking address, and none for the normal viewers.

Open the console at `http://127.0.0.1:8443` and sign in. The pages an analyst uses, in order:

- **Overview**: open incidents, how many are critical or high, how many nobody has picked up, alerts per day, open incidents by severity, the ATT&CK techniques in them, and **Look at these first**, a list of the highest-scoring incidents.
- **Detections**: one row per alert, with score, severity, the rule that matched, the address or user it concerns, and its ATT&CK techniques. The recorded logs give *SQL Injection Strings In URI* (T1190), *Source Code Enumeration Detection by Keyword* (T1083), *Password guessing on a web sign-in* (T1110.001), *Web sign-in worked after many refused attempts* (T1078), *Administration page opened after it was refused* (T1068), *Suspicious User-Agents Related To Recon Tools* (T1190, with the list of accounts that was read, T1213) and *Search for hidden pages or items on a web server* (T1595.003).
- **Incidents**: related alerts joined into one story. The larger incident scores 86 (high) and has seven detections across six ATT&CK stages: Initial Access, Discovery, Credential Access, Privilege Escalation, Collection and Reconnaissance. Its page says in a sentence what each rule found, and shows the full log entry behind each alert and the buttons to assign it, give a verdict or close it. The attack graph shows the attacking address and the web server it reached. The second incident scores 80 (high).
- **Search in your SIEM or Wireshark**: queries for Splunk, Elastic, Wazuh and Wireshark that find this incident, on its page and under each alert. ALA writes them, not a language model.
- **AI summary (advisory)**: optional, from a local model. The model in the film (qwen2.5:7b) suggests "Real attack" and names the log entries it used; a click opens each one. Models can be wrong: an earlier answer in this lab said "False alarm". So ALA adds a warning when a model calls a serious incident harmless.
- **Orchestrator**: answers questions such as "What should I look at first?" from built-in lookups, or with a language model if one is connected (see [llm.md](llm.md)).
- **ATT&CK coverage**: the techniques seen in your logs (red) and those a rule or model looks for (green).
- **Compliance**: reports for SOC 2, ISO 27001, PCI DSS, the DPDP Act and CERT-In.
- **Change history**: who changed what, signed, with rollback.
- **The bell**: the newest alerts, on every page, as they arrive. An administrator sets up e-mail alerts under **Notifications**. None were set up in the lab.

---

## 6. SIEM dashboards (Splunk, Elastic/Kibana, OpenSearch, Wazuh)

**Yes — ALA builds dashboards for all four.** **This was tested against stand-ins for these products, not against live servers** (see [testing.md](testing.md)), so try it on a test instance first. Dashboard content is defined once ([`src/ala/siem/content.py`](../src/ala/siem/content.py)) and rendered into each SIEM's native objects ([`splunk.py`](../src/ala/siem/splunk.py), [`kibana.py`](../src/ala/siem/kibana.py), [`opensearch.py`](../src/ala/siem/opensearch.py)).

**5 dashboards, 46 panels:** Overview · Clouds and cloud services · MITRE ATT&CK · Identity and access · Computers and network. Panels include number tiles, severity-over-time charts, bar breakdowns (by rule/host/user/cloud), and incident tables. Alongside dashboards it deploys **detection/alert rules and scheduled searches**.

| Target | What ALA creates |
|---|---|
| **Splunk** | Dashboards, alerts on ALA findings, scheduled searches (management API) |
| **Elastic (Kibana)** | Kibana dashboards + Elastic Security detection rules |
| **OpenSearch** | OpenSearch dashboards + alerting monitors |
| **Wazuh** | Wazuh-dashboard dashboards + indexer monitors (+ decoders/rules shipped in `src/ala/data/siem/wazuh/`) |

**Two ways to use it:**

1. **Export a Sigma rule to a SIEM query** (no connection needed):
   ```bash
   .venv/Scripts/python -m ala.cli rules convert src/ala/rules/attack_unix_network.yml --target splunk
   # targets: splunk | eql | esql | opensearch | wazuh
   ```
   One of the converted rules (Splunk SPL):
   ```spl
   # ala-atk-stripped Debug information removed from a program in a temporary folder
   search index=* sourcetype="sysmon:linux" EventCode=1 (Image="*/strip" AND (CommandLine="*/tmp/*" OR CommandLine="*/dev/shm/*" OR CommandLine="*/var/tmp/*"))
   ```
   Not every rule converts, and ALA gives the reason for each one it leaves out. Of its own 289 rules that raise alerts, 182 convert to Splunk, 143 to Wazuh, 139 to Elastic and 139 to OpenSearch. None of the 49 cloud rules convert, and none of the web rules convert to Wazuh. The 32 correlations, such as password guessing, stay in ALA too. What they find still reaches your SIEM, as ALA alerts.

2. **Package & deploy dashboards to a connected SIEM** (needs the `siem:deploy` privilege and SIEM credentials): `POST /api/v1/siem/{integration}/deploy` — see [`console.md`](./console.md) and `src/ala/api/siem.py`. `siem_plan` previews the objects before `siem_deploy` creates them.
