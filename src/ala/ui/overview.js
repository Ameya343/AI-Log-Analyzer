/* The first page: what is open now, how many alerts came in, and whether ALA itself is well. */
(function () {
  "use strict";
  const A = window.ALA;
  const { api, h, svg, sev, ago } = A;
  const day = (d, opts) => new Date(d + "T00:00:00Z").toLocaleDateString(undefined, Object.assign({ timeZone: "UTC" }, opts));
  const n = (x) => Number(x || 0).toLocaleString();

  function kpi(label, value, sub, href) {
    const kids = [h("div.label", label), h("div.value", n(value)), h("div.sub", sub || "\u00a0")];
    return href ? h("a.kpi", { href }, kids) : h("div.kpi", kids);
  }

  function niceMax(v) {
    if (v <= 4) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    return [1, 2, 4, 5, 10].map((m) => m * p).find((m) => m >= v);
  }

  /* Stacked columns, one per day: critical and high alerts on the baseline, where their heights can be compared, and
     the rest above. Every day can be reached with the mouse and the keyboard; the same numbers are in the table. */
  function alertsChart(rows) {
    const box = h("div.chart"), W = 760, H = 230, L = 44, B = 24, T = 8;
    const data = rows.map((r) => ({ day: r.day, hot: r.critical + r.high, calm: r.medium + r.low, r }));
    const max = niceMax(Math.max(...data.map((d) => d.hot + d.calm)));
    const tip = h("div.tip.hidden", { role: "status" });
    function draw() {
      const width = Math.max(320, box.clientWidth || W), plot = H - B - T, band = (width - L) / data.length, bar = Math.min(24, band * 0.62);
      const y = (v) => T + plot - (v / max) * plot;
      const root = svg("svg", { viewBox: `0 0 ${width} ${H}`, role: "group", "aria-label": "Alerts per day" });
      for (const f of [0, 0.25, 0.5, 0.75, 1]) {
        const v = max * f;
        root.append(svg("line", { class: f ? "gridline" : "baseline", x1: L, x2: width, y1: y(v), y2: y(v) }), svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, n(v)));
      }
      const every = Math.ceil(56 / band);                    // as many dates as fit side by side
      data.forEach((d, i) => {
        const x = L + i * band + (band - bar) / 2, name = day(d.day, { weekday: "long", day: "numeric", month: "long" });
        const g = svg("g", { class: "day", tabindex: "0", role: "img", "aria-label": `${name}: ${d.hot} critical and high, ${d.calm} medium and low` },
          svg("rect", { class: "hit", x: L + i * band, y: T, width: band, height: plot }));
        const gap = d.hot && d.calm ? 2 : 0, top = (yy, height) => { const r = Math.min(4, height, bar / 2); return `M${x},${yy + height}V${yy + r}Q${x},${yy} ${x + r},${yy}H${x + bar - r}Q${x + bar},${yy} ${x + bar},${yy + r}V${yy + height}Z`; };
        const flat = (yy, height) => `M${x},${yy + height}V${yy}H${x + bar}V${yy + height}Z`;
        const px = (v) => (v ? Math.max(2, (v / max) * plot) : 0);
        const hot = px(d.hot), calm = px(d.calm), base = T + plot;
        if (hot) g.append(svg("path", { class: "hot", d: (calm ? flat : top)(base - hot, hot) }));
        if (calm) g.append(svg("path", { class: "calm", d: top(base - hot - gap - calm, calm) }));
        const show = () => {
          tip.replaceChildren(h("b", name), ...["critical", "high", "medium", "low"].map((s) => h("div.line", h("span", A.sentence(s)), h("b", n(d.r[s])))));
          tip.classList.remove("hidden");
          const at = (L + (i + 0.5) * band) * (box.clientWidth / width), w = tip.offsetWidth;
          tip.style.left = Math.max(0, Math.min(box.clientWidth - w, at + (at > box.clientWidth / 2 ? -w - 14 : 14))) + "px"; tip.style.top = "8px";
        };
        for (const e of ["pointerenter", "focus"]) g.addEventListener(e, show);
        for (const e of ["pointerleave", "blur"]) g.addEventListener(e, () => tip.classList.add("hidden"));
        root.append(g);
        if ((data.length - 1 - i) % every === 0) root.append(svg("text", { x: x + bar / 2, y: H - 6, "text-anchor": "middle" }, day(d.day, { day: "numeric", month: "short" })));
      });
      box.replaceChildren(root, tip);
    }
    const watch = new ResizeObserver(() => draw());
    watch.observe(box); A.onLeave(() => watch.disconnect());
    return box;
  }

  function alertsCard(first) {
    const range = h("select.inline", { "aria-label": "Period" }, [7, 14, 30].map((d) => h("option", { value: d }, `Last ${d} days`)));
    range.value = "14";
    const asTable = h("button.ghost.small", { type: "button", "aria-pressed": "false" }, "Show as table");
    const body = h("div"), note = h("p.small.muted");
    let doc = first, tableOn = false;
    function render() {
      const rows = doc.alerts_by_day, total = rows.reduce((s, r) => s + r.low + r.medium + r.high + r.critical, 0), hot = rows.reduce((s, r) => s + r.high + r.critical, 0);
      note.textContent = `${A.plural(total, "alert")}, ${n(hot)} of them critical or high` + (doc.historical ? `. These are older logs: the period ends on ${day(rows[rows.length - 1].day, { day: "numeric", month: "long", year: "numeric" })}.` : ".");
      if (!total) body.replaceChildren(A.empty("No alerts in this period"));
      else if (tableOn) body.replaceChildren(A.table(["Day", "Critical", "High", "Medium", "Low"], rows.slice().reverse().map((r) => h("tr", h("td", day(r.day, { weekday: "short", day: "numeric", month: "short" })), ["critical", "high", "medium", "low"].map((s) => h("td", n(r[s])))))));
      else body.replaceChildren(alertsChart(rows));
    }
    asTable.addEventListener("click", () => { tableOn = !tableOn; asTable.textContent = tableOn ? "Show as chart" : "Show as table"; asTable.setAttribute("aria-pressed", String(tableOn)); render(); });
    range.addEventListener("change", A.act(async () => { doc = await api("/overview?days=" + range.value); render(); }));
    render();
    return h("div.card", h("div.head", h("div", h("h2", "Alerts per day"), note), range, asTable),
      h("div.legendrow", h("span", h("i.swatch.hot"), "Critical and high"), h("span", h("i.swatch"), "Medium and low")), body);
  }

  function bars(rows, long) {                       // [{name, value, href, cls, title}]
    const max = Math.max(1, ...rows.map((r) => r.value));
    return h("div.bars" + (long ? ".long" : ""), rows.map((r) => {
      const fill = h("span.fill" + (r.cls ? "." + r.cls : "")); fill.style.width = (r.value / max) * 100 + "%";
      const kids = long ? [h("span.name", r.name), h("span.n", n(r.value)), h("span.track", fill)] : [h("span.name", r.name), h("span.track", fill), h("span.n", n(r.value))];
      return r.href ? h("a", { href: r.href, title: r.title }, kids) : h("div.barrow", { title: r.title }, kids);
    }));
  }

  function systemCard(s) {
    const m = (s.pipeline || {}).metrics || {}, det = s.detection || {}, llm = s.llm || {}, integ = s.integrations || {}, ag = s.agents || {};
    const line = (label, ok, text, href) => h("tr", h("td", href ? h("a", { href }, label) : label), h("td", h("span.pill" + (ok === null ? "" : ok ? ".ok" : ".warn"), ok === null ? "off" : ok ? "fine" : "check")), h("td.small", text));
    const failing = integ.failing || [], quiet = (ag.late || 0) + (ag.silent || 0);
    return h("div.card", h("h2", "ALA itself"), h("table", h("tbody",
      line("Logs", !!m.ala_events_total, m.ala_events_total ? `${n(m.ala_events_total)} events read${m.ala_parse_failures_total ? `, ${n(m.ala_parse_failures_total)} unreadable` : ""}` : "no logs yet", A.can("health:read") ? "#/health" : null),
      line("Detection", !det.rule_errors, `${n(det.rules)} rules and ${n(det.patterns)} of your own${det.rule_errors ? `, ${det.rule_errors} with errors` : ""}`, A.can("rules:read") ? "#/patterns" : null),
      line("AI model", llm.source === "integration" ? llm.last_test_ok !== false : llm.enabled ? true : null, llm.source === "integration" ? `${llm.name} ${llm.model || ""}` : llm.enabled ? `${llm.provider} ${llm.model || ""}` : "not connected; built-in answers only"),
      line("Integrations", integ.total ? !failing.length : null, integ.total ? (failing.length ? "failing: " + failing.join(", ") : `${integ.enabled} of ${integ.total} switched on`) : "none yet", A.can("connectors:read") ? "#/integrations" : null),
      line("Endpoint agents", ag.total ? !quiet : null, ag.total ? (quiet ? `${quiet} of ${ag.total} late or silent` : `${ag.total} reporting`) : "none yet"),
      line("Audit trail", true, `${n((s.audit || {}).chain_entries)} signed ${(s.audit || {}).chain_entries === 1 ? "entry" : "entries"}`))));
  }

  A.addView("overview", async function (_, view) {
    const [o, top] = await Promise.all([api("/overview?days=14"), api("/incidents?status=open&limit=6")]);
    const see = (s) => "#/incidents/" + s, urgent = o.open.critical + o.open.high;
    const first = h("div.kpis",
      kpi("Open incidents", o.open_total, "all severities", "#/incidents"),
      kpi("Critical and high", urgent, urgent ? "start with these" : "nothing urgent", see(o.open.critical ? "critical" : "high")),
      kpi("Nobody assigned", o.unassigned, o.unassigned ? "waiting for somebody" : "everything has an owner", "#/incidents"),
      A.can("incidents:triage") ? kpi("Assigned to you", o.assigned_to_me, "open incidents", "#/incidents") : kpi("Attack techniques", o.techniques.length, "in open incidents", A.can("attack:read") ? "#/attack" : null));
    const queue = h("div.card", h("div.head", h("h2", "Look at these first"), h("a", { href: "#/incidents" }, "All incidents")),
      top.length ? h("div.inclist", top.map((r) => h("a", { href: "#/incident/" + encodeURIComponent(r.id) }, h("span.score", String(r.score)),
        h("span", h("strong", r.title), h("div.small.muted", `${r.detections} detection${r.detections === 1 ? "" : "s"}, ${r.assignee ? "with " + r.assignee : "nobody assigned"}, last seen ${ago(r.last_seen)}`)), sev(r.severity)))) :
        A.empty("No open incidents", "New ones appear here as soon as ALA finds them."));
    const open = h("div.card", h("h2", "Open incidents by severity"), bars(A.SEVERITIES.slice().reverse().map((s) => ({ name: A.sentence(s), value: o.open[s], cls: s, href: see(s) }))));
    const tech = h("div.card", h("h2", "Attack techniques in open incidents"), o.techniques.length ? bars(o.techniques.map((t) => ({ name: `${t.name} (${t.id})`, value: t.incidents, title: A.plural(t.incidents, "incident") })), true) : A.empty("None"));
    const side = h("div", open, tech);
    view.append(first, h("div.grid2", h("div", alertsCard(o), queue), side));
    if (A.can("health:read")) api("/orchestrator/status").then((s) => side.append(systemCard(s))).catch(() => {});
  });
})();
