"""Auditor reports: per framework and period, with control status, evidence and operational metrics.

Each report is stored with its SHA-256 and an Ed25519 signature, and the audit chain is anchored
first, so an auditor can prove the report and the trail behind it were not altered. Auditors can
attest a report (recorded in the audit chain).
"""
from __future__ import annotations

import csv
import hashlib
import io
from statistics import median
from typing import Any

from .. import ATTACK_RELEASE, __version__
from ..security.sanitize import csv_cell, html as esc
from ..util.ids import random_id
from ..util.jsonutil import canonical_json
from ..util.timeutil import parse_time, to_iso, utcnow
from . import checks as checks_mod
from .frameworks import get

ORDER = {"fail": 0, "warn": 1, "info": 2, "pass": 3}


def _metrics(ctx: Any, tenant: str, start: str, end: str) -> dict[str, Any]:
    dets = ctx.store.detections_between(tenant, start, end)
    incs = ctx.store.incidents_between(tenant, start, end)
    verdicts = ctx.store.list_verdicts(tenant, since=start)
    first_verdict: dict[str, str] = {}
    for v in verdicts:
        if v["incident_id"]:
            first_verdict.setdefault(v["incident_id"], v["created_at"])
    tta = [(parse_time(first_verdict[i.id]) - parse_time(i.created_at)).total_seconds() / 3600
           for i in incs if i.id in first_verdict]
    labels: dict[str, int] = {}
    for v in verdicts:
        labels[v["label"]] = labels.get(v["label"], 0) + 1
    sev: dict[str, int] = {}
    for d in dets:
        sev[d.severity] = sev.get(d.severity, 0) + 1
    return {"detections": len(dets), "incidents": len(incs), "by_severity": sev, "verdicts": labels,
            "median_hours_to_first_verdict": round(median(tta), 2) if tta else None,
            "events_analysed": ctx.store.count_events(tenant, start, end)}


def build(ctx: Any, tenant: str, framework_id: str, start: str, end: str, actor: str) -> dict[str, Any]:
    fw = get(framework_id)
    ctx.audit.anchor(tenant)
    cache: dict[str, dict[str, Any]] = {}
    controls = []
    for c in fw["controls"]:
        results = []
        for name in c.get("checks", []):
            if name not in cache:
                cache[name] = checks_mod.run(ctx, name, tenant, start, end)
            results.append({"check": name, **cache[name]})
        worst = min((r["status"] for r in results), key=lambda s: ORDER[s], default="info")
        status = {"fail": "gap", "warn": "partial", "info": "manual-review", "pass": "met"}[worst]
        controls.append({"id": c["id"], "title": c["title"], "status": status, "checks": results,
                         "techniques": c.get("techniques", [])})
    summary = {s: sum(1 for c in controls if c["status"] == s) for s in ("met", "partial", "gap", "manual-review")}
    content = {"id": random_id("rpt-"), "tenant": tenant, "framework": {"id": fw["id"], "name": fw["name"],
                                                                         "note": fw.get("note")},
               "period": {"start": start, "end": end}, "generated_at": to_iso(utcnow()), "generated_by": actor,
               "ala_version": __version__, "attack_release": ATTACK_RELEASE, "summary": summary,
               "controls": controls, "metrics": _metrics(ctx, tenant, start, end),
               "audit_chain": ctx.audit.verify(tenant)}
    body = canonical_json(content).encode()
    sha = hashlib.sha256(body).hexdigest()
    sig = ctx.keys.sign_bytes(tenant, body)
    ctx.store.add_report({"id": content["id"], "tenant_id": tenant, "framework": framework_id, "period_start": start,
                          "period_end": end, "created_at": content["generated_at"], "created_by": actor,
                          "sha256": sha, "signature": sig, "attestations": [], "content": content})
    ctx.audit.record(tenant, actor, "compliance.report", content["id"], {"framework": framework_id, "sha256": sha})
    return {**content, "sha256": sha, "signature": sig}


def verify(ctx: Any, tenant: str, report_id: str) -> bool:
    row = ctx.store.get_report(tenant, report_id)
    if not row:
        return False
    body = canonical_json(row["content"]).encode()
    return hashlib.sha256(body).hexdigest() == row["sha256"] and ctx.keys.verify_bytes(tenant, body, row["signature"])


def attest(ctx: Any, tenant: str, report_id: str, actor: str, statement: str) -> dict[str, Any]:
    row = ctx.store.get_report(tenant, report_id)
    if not row:
        raise KeyError(report_id)
    entry = {"by": actor, "at": to_iso(utcnow()), "statement": statement[:2000], "sha256": row["sha256"]}
    atts = list(row["attestations"] or []) + [entry]
    ctx.store.update_report(tenant, report_id, attestations=atts)
    ctx.audit.record(tenant, actor, "compliance.attest", report_id, {"sha256": row["sha256"]})
    return entry


def to_csv(content: dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["framework", "control", "title", "status", "check", "check_status", "summary"])
    for c in content["controls"]:
        for ch in c["checks"] or [{"check": "", "status": "", "summary": ""}]:
            w.writerow([csv_cell(content["framework"]["id"]), csv_cell(c["id"]), csv_cell(c["title"]),
                        csv_cell(c["status"]), csv_cell(ch["check"]), csv_cell(ch["status"]), csv_cell(ch["summary"])])
    return buf.getvalue()


_STATUS_META = {"met": ("Met", "#1a7f37", "#e7f6ec"), "partial": ("Partial", "#9a6700", "#fdf4e2"),
                "gap": ("Gap", "#cf222e", "#fde8e8"), "manual-review": ("Manual review", "#57606a", "#eef1f5")}
_CHECK_COLOR = {"pass": "#1a7f37", "warn": "#9a6700", "fail": "#cf222e", "info": "#57606a"}

_REPORT_CSS = (
    "<style>"
    ":root{color-scheme:light}*{box-sizing:border-box}"
    "body{font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1f2328;margin:0;"
    "background:#f6f8fa;line-height:1.55}"
    ".wrap{max-width:960px;margin:0 auto;padding:32px 24px 64px}"
    "header{border-bottom:3px solid #1d63c4;padding-bottom:16px;margin-bottom:8px}"
    ".brand{font-size:12px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:#1d63c4}"
    "h1{font-size:26px;margin:4px 0 8px}h2{font-size:17px;margin:30px 0 12px}"
    ".meta{color:#57606a;font-size:13px}.meta b{color:#1f2328}"
    ".cards{display:flex;flex-wrap:wrap;gap:12px;margin:8px 0 6px}"
    ".card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:14px 16px}"
    ".headline{flex:1 1 170px}.big{font-size:32px;font-weight:700;line-height:1.05}"
    ".tile{flex:1 1 110px;background:#fff;border:1px solid #d0d7de;border-left:4px solid #57606a;border-radius:8px;padding:10px 14px}"
    ".tile .n{font-size:24px;font-weight:700}.tile .l{color:#57606a;font-size:12px}"
    ".bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:#eaeef2;margin:8px 0 10px}"
    ".bar span{display:block;height:100%}"
    ".legend{display:flex;flex-wrap:wrap;gap:16px;font-size:12.5px;color:#57606a}"
    ".lg{display:inline-flex;align-items:center;gap:6px}.lg i{width:10px;height:10px;border-radius:3px;display:inline-block}.lg b{color:#1f2328}"
    "dl.dl{display:grid;grid-template-columns:auto 1fr;gap:8px 20px;font-size:13.5px;margin:0}"
    "dl.dl dt{color:#57606a}dl.dl dd{margin:0}"
    ".chip{display:inline-block;background:#eef1f5;border-radius:12px;padding:1px 10px;margin:2px 4px 2px 0;font-size:12.5px}"
    "table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #d0d7de;border-radius:10px;overflow:hidden}"
    "th,td{border-bottom:1px solid #e3e7ec;padding:10px 12px;vertical-align:top;text-align:left}"
    "th{background:#f6f8fa;font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;color:#57606a}"
    "tr:last-child td{border-bottom:0}"
    ".cid b{font-size:14px}.ct{color:#57606a;font-size:12.5px;margin-top:2px}"
    ".badge{display:inline-block;font-weight:600;font-size:12.5px;padding:2px 10px;border-radius:12px;white-space:nowrap}"
    ".tech{display:inline-block;font-family:ui-monospace,Consolas,monospace;font-size:11.5px;background:#eef1f5;border-radius:5px;padding:1px 6px;margin:1px 3px 1px 0}"
    ".tc{min-width:92px}"
    "ul.ck{margin:0;padding:0;list-style:none}ul.ck li{display:flex;gap:8px;padding:3px 0}"
    ".cs{flex:none;font-weight:700;font-size:11px;text-transform:uppercase;width:38px}"
    ".cbody b{font-weight:600}.csum{color:#57606a;font-size:12.5px}"
    ".note{background:#fff;border:1px solid #d0d7de;border-left:4px solid #1d63c4;border-radius:8px;padding:10px 14px;font-size:13.5px}"
    ".integrity{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:14px 16px;font-size:13px}"
    ".integrity p{margin:4px 0}.ok{color:#1a7f37;font-weight:600}.broken{color:#cf222e;font-weight:700}"
    "code{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all;background:#f6f8fa;padding:1px 4px;border-radius:4px}"
    ".muted{color:#8b949e}footer{margin-top:28px;color:#8b949e;font-size:12px;text-align:center}"
    "table.kv td:first-child{color:#57606a;width:210px;font-size:13px;background:#fbfcfd;font-weight:500}"
    "table.kv td{font-size:13.5px}"
    ".finding{background:#fff;border:1px solid #d0d7de;border-left:4px solid #cf222e;border-radius:10px;padding:12px 16px;margin:10px 0}"
    ".finding.partial{border-left-color:#9a6700}.finding.manual-review{border-left-color:#57606a}"
    ".fhead{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:4px}.fhead b{font-size:14.5px}"
    ".action{color:#57606a;font-size:12.5px;margin-top:6px}.action b{color:#1f2328}"
    ".clean{background:#e7f6ec;border:1px solid #abdcb8;border-radius:8px;padding:10px 14px;color:#1a7f37;font-weight:600;font-size:13.5px}"
    "@media print{body{background:#fff}.wrap{max-width:none;padding:0}.card,.tile,table,.integrity,.note,.finding,tr{break-inside:avoid}}"
    "</style>")


def to_html(content: dict[str, Any], sha: str = "", sig: str = "") -> str:
    fw, s, m = content["framework"], content["summary"], content["metrics"]
    audit = content.get("audit_chain") or {}
    total = sum(s.values()) or 1
    coverage = round(100 * s.get("met", 0) / total)

    seg = "".join(f'<span style="width:{round(100 * s.get(k, 0) / total, 2)}%;background:{_STATUS_META[k][1]}"></span>'
                  for k in ("met", "partial", "gap", "manual-review") if s.get(k, 0))
    legend = "".join(f'<span class="lg"><i style="background:{_STATUS_META[k][1]}"></i>{_STATUS_META[k][0]} '
                     f'&middot; <b>{s.get(k, 0)}</b></span>' for k in ("met", "partial", "gap", "manual-review"))

    by_sev = m.get("by_severity") or {}
    sev_chips = "".join(f'<span class="chip">{esc(k)} <b>{int(by_sev.get(k, 0))}</b></span>'
                        for k in ("critical", "high", "medium", "low") if by_sev.get(k)) or '<span class="muted">none</span>'
    verdicts = m.get("verdicts") or {}
    verdict_chips = "".join(f'<span class="chip">{esc(str(k).replace("_", " "))} <b>{int(v)}</b></span>'
                            for k, v in verdicts.items()) or '<span class="muted">none</span>'
    mttv = m.get("median_hours_to_first_verdict")
    mttv_text = f"{mttv} h" if mttv is not None else "&mdash;"

    def techchips(c: dict[str, Any]) -> str:
        return "".join(f'<span class="tech">{esc(t)}</span>' for t in c.get("techniques") or []) \
            or '<span class="muted">&mdash;</span>'

    def evidence_list(checks: list[dict[str, Any]]) -> str:
        return "".join(
            f'<li><span class="cs" style="color:{_CHECK_COLOR.get(ch["status"], "#57606a")}">{esc(ch["status"])}</span>'
            f'<div class="cbody"><b>{esc(ch["check"])}</b><div class="csum">{esc(ch["summary"])}</div></div></li>'
            for ch in checks) or '<li class="muted">No automated check &mdash; assess this control by hand.</li>'

    rows = []
    for c in content["controls"]:
        label, fg, bg = _STATUS_META.get(c["status"], (c["status"], "#57606a", "#eef1f5"))
        rows.append(f'<tr><td class="cid"><b>{esc(c["id"])}</b><div class="ct">{esc(c["title"])}</div></td>'
                    f'<td><span class="badge" style="color:{fg};background:{bg}">{esc(label)}</span></td>'
                    f'<td class="tc">{techchips(c)}</td><td><ul class="ck">{evidence_list(c["checks"])}</ul></td></tr>')

    findings = sorted((c for c in content["controls"] if c["status"] in ("gap", "partial", "manual-review")),
                      key=lambda c: {"gap": 0, "partial": 1, "manual-review": 2}.get(c["status"], 3))

    p: list[str] = []
    p.append('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width, initial-scale=1">')
    p.append(f'<title>{esc(fw["name"])} - compliance report</title>{_REPORT_CSS}</head><body><div class="wrap">')
    p.append('<header><div class="brand">AI Log Analyzer &middot; Compliance report</div>'
             f'<h1>{esc(fw["name"])}</h1>'
             f'<div class="meta">Control-effectiveness report for the period '
             f'<b>{esc(content["period"]["start"])}</b> to <b>{esc(content["period"]["end"])}</b></div></header>')

    # 1. Document control
    p.append('<h2>Document control</h2><table class="kv"><tbody>'
             f'<tr><td>Framework</td><td><b>{esc(fw["name"])}</b> ({esc(fw["id"])})</td></tr>'
             f'<tr><td>Organisation</td><td>{esc(content["tenant"])}</td></tr>'
             f'<tr><td>Reporting period</td><td>{esc(content["period"]["start"])} to {esc(content["period"]["end"])}</td></tr>'
             f'<tr><td>Report id</td><td><code>{esc(str(content.get("id", "")))}</code></td></tr>'
             f'<tr><td>Generated</td><td>{esc(content["generated_at"])} by {esc(content["generated_by"])}</td></tr>'
             f'<tr><td>Engine</td><td>AI Log Analyzer {esc(str(content.get("ala_version", "")))} '
             f'&middot; ATT&amp;CK {esc(str(content.get("attack_release", "")))}</td></tr>'
             '<tr><td>Classification</td><td>Confidential &mdash; contains security log data</td></tr>'
             '<tr><td>Assurance</td><td>Automated control-effectiveness evidence from log telemetry; '
             'not an independent audit opinion or certification</td></tr></tbody></table>')

    # 2. Executive summary
    p.append('<h2>Executive summary</h2><div class="cards">'
             f'<div class="card headline"><div class="big">{coverage}%</div>'
             f'<div class="meta">of {total} controls fully met</div></div>')
    for k in ("met", "partial", "gap", "manual-review"):
        p.append(f'<div class="tile" style="border-left-color:{_STATUS_META[k][1]}">'
                 f'<div class="n">{s.get(k, 0)}</div><div class="l">{_STATUS_META[k][0]}</div></div>')
    p.append(f'</div><div class="bar">{seg}</div><div class="legend">{legend}</div>')
    if fw.get("note"):
        p.append(f'<p class="note" style="margin-top:14px">{esc(fw.get("note"))}</p>')

    # 3. Operational metrics
    p.append('<h2>Operational metrics</h2><div class="card"><dl class="dl">'
             f'<dt>Events analysed</dt><dd>{int(m.get("events_analysed", 0)):,}</dd>'
             f'<dt>Detections raised</dt><dd>{int(m.get("detections", 0)):,}</dd>'
             f'<dt>Incidents opened</dt><dd>{int(m.get("incidents", 0)):,}</dd>'
             f'<dt>Detections by severity</dt><dd>{sev_chips}</dd>'
             f'<dt>Analyst verdicts</dt><dd>{verdict_chips}</dd>'
             f'<dt>Median time to first verdict</dt><dd>{mttv_text}</dd></dl></div>')

    # 4. Control testing matrix
    p.append(f'<h2>Control testing matrix ({len(content["controls"])})</h2>'
             '<table><thead><tr><th>Control</th><th>Result</th><th>ATT&amp;CK</th>'
             '<th>Automated test &amp; evidence</th></tr></thead>'
             f'<tbody>{"".join(rows)}</tbody></table>')

    # 5. Findings & exceptions
    p.append(f'<h2>Findings &amp; exceptions ({len(findings)})</h2>')
    if not findings:
        p.append('<div class="clean">No exceptions &mdash; every assessed control was met for the period.</div>')
    for c in findings:
        label, fg, bg = _STATUS_META.get(c["status"], (c["status"], "#57606a", "#eef1f5"))
        failed = [ch for ch in c["checks"] if ch["status"] in ("fail", "warn")]
        act = {"gap": "Remediate the failing check(s), then re-run the report to confirm the control passes.",
               "partial": "Close the warning(s); some evidence is present but the control is not fully met.",
               "manual-review": "Assign an owner to assess this control by hand and attach evidence."}.get(
            c["status"], "Review this control.")
        p.append(f'<div class="finding {esc(c["status"])}"><div class="fhead">'
                 f'<span class="badge" style="color:{fg};background:{bg}">{esc(label)}</span>'
                 f'<b>{esc(c["id"])}</b> {esc(c["title"])} {techchips(c)}</div>'
                 f'<ul class="ck">{evidence_list(failed or c["checks"])}</ul>'
                 f'<div class="action"><b>Recommended action:</b> {esc(act)}</div></div>')

    # 6. Using this report in GRC
    grc = [("Gap", "Raise a remediation task with an owner and due date",
            "Does the check pass when the report is re-run?"),
           ("Partial", "Close the open warnings and strengthen the control",
            "Is the remaining evidence in place?"),
           ("Manual review", "Assign an owner to assess and attach evidence",
            "Is there a documented, dated decision?"),
           ("Met control", "Keep the evidence in the control register",
            "Still passing in the next reporting period?"),
           ("This report", "Store the sealed copy; share with the auditor or customer",
            "Do the hash and signature verify?"),
           ("Operational metrics", "Feed the management / security review",
            "Were detections triaged within SLA?")]
    grc_rows = "".join(f'<tr><td><b>{esc(a)}</b></td><td>{esc(b)}</td><td>{esc(cc)}</td></tr>' for a, b, cc in grc)
    p.append('<h2>Using this report in GRC</h2>'
             '<table><thead><tr><th>Report item</th><th>GRC action</th><th>What to check</th></tr></thead>'
             f'<tbody>{grc_rows}</tbody></table>')

    # 7. Sources & limits
    note_txt = f' {esc(fw.get("note"))}' if fw.get("note") else ""
    p.append('<h2>Sources &amp; limits</h2><div class="note">'
             f'<p><b>Framework:</b> {esc(fw["name"])}.{note_txt}</p>'
             '<p>AI Log Analyzer automates the technical, log-derived controls and supplies the evidence and '
             'operational metrics above. It does not replace an independent auditor, assessor or CPA attestation; '
             'controls shown as &ldquo;manual review&rdquo; require human assessment.</p>'
             f'<p>Status reflects the reporting period only (generated {esc(content["generated_at"])}). This report '
             'describes your control posture from security log telemetry and is not an official certification or '
             'legal advice.</p></div>')

    # 8. Report integrity
    p.append('<h2>Report integrity</h2><div class="integrity">')
    if audit.get("valid"):
        p.append(f'<p>Audit trail: <span class="ok">verified</span> ({int(audit.get("entries", 0))} entries).</p>')
    else:
        p.append(f'<p>Audit trail: <span class="broken">BROKEN</span> &mdash; {esc(str(audit.get("reason", "")))}</p>')
    p.append('<p>This report is sealed: any change to its contents breaks the hash and signature below.</p>'
             f'<p>SHA-256 <code>{esc(sha)}</code></p>'
             f'<p>Ed25519 signature <code>{esc(sig)}</code></p></div>')
    p.append(f'<footer>Confidential &middot; contains security log data &middot; AI Log Analyzer compliance report '
             f'for {esc(fw["name"])}.</footer></div></body></html>')
    return "".join(p)
