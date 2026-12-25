/* Detection content: the ATT&CK matrix with one page per technique, and the searchable list of all rules. */
(function () {
  "use strict";
  const A = window.ALA;
  const { api, post, h, sev, fmt, ago, act, dialog, toast, table, empty, plural } = A;
  const num = (n) => Number(n || 0).toLocaleString();
  const pill = (text, cls) => h("span.pill." + (cls || "neutral"), text);
  const card = (...kids) => h("div.card", ...kids);
  // an address from outside is only ever a link when it is plainly a web page
  const link = (url, text) => (/^https:\/\/[\w.-]+\//.test(url || "") ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text || url) : h("span", text || url));

  // -------------------------------------------------------------- ATT&CK
  const STATUS = {
    fired: ["Seen", "a rule or model detected it in your logs"], covered: ["Covered", "at least one active rule or model looks for it"],
    guidance: ["Guidance only", "no reliable log pattern: ALA shows what MITRE says to look for"],
    outside: ["Not in your logs", "happens on the attacker's own systems before the attack"], open: ["Open", "nothing looks for it"],
  };

  A.addView("attack", async function (id, view) {
    if (id) return technique(id, view);
    const cov = await api("/attack/coverage");
    const kids = {}, by = Object.fromEntries(cov.techniques.map((t) => [t.id, t]));
    for (const t of cov.techniques) if (t.sub) (kids[t.id.split(".")[0]] = kids[t.id.split(".")[0]] || []).push(t);
    const count = (s) => cov.techniques.filter((t) => t.status === s).length;
    const best = (t) => [t, ...(kids[t.id] || [])].reduce((a, b) => (Object.keys(STATUS).indexOf(a.status) <= Object.keys(STATUS).indexOf(b.status) ? a : b)).status;
    let only = "", words = [];
    const matrix = h("div.matrix"), search = h("input", { type: "search", placeholder: "Find a technique, e.g. T1059, phishing or token", "aria-label": "Find a technique" });
    const fits = (t) => (!only || t.status === only) && words.every((w) => `${t.id} ${t.name}`.toLowerCase().includes(w));
    function cellFor(t, listed) {
      const subs = kids[t.id] || [], have = subs.filter((s) => s.status === "fired" || s.status === "covered").length, s = listed ? t.status : best(t);
      return h("a.cell." + s, { href: "#/attack/" + t.id, title: `${t.name}: ${STATUS[s][0]}, ${STATUS[s][1]}` },
        h("b", t.id), " ", t.name, h("small", [STATUS[s][0], t.fired ? plural(t.fired, "detection") : "", subs.length && !listed ? `${have} of ${subs.length} sub-techniques` : ""].filter(Boolean).join(", ")));
    }
    function draw() {
      const listed = Boolean(only || words.length);           // while searching, sub-techniques are listed too
      const cols = cov.tactics.map((tac) => [tac, cov.techniques.filter((t) => t.tactics.includes(tac.id) && (listed ? fits(t) : !t.sub))]).filter(([, l]) => l.length);
      matrix.replaceChildren(...(cols.length ? cols.map(([tac, list]) => h("div.col", h("h3", tac.name, h("small", ` ${list.length}`)), list.map((t) => cellFor(t, listed)))) : [empty("No technique fits", "Change the words or choose All.")]));
    }
    const chips = h("div.row.filters", { role: "group", "aria-label": "Show" }, [["", `All ${num(cov.total_techniques)}`], ...Object.keys(STATUS).filter(count).map((s) => [s, `${STATUS[s][0]} ${num(count(s))}`])]
      .map(([s, text]) => h("button.filter" + (s ? "." + s : ""), { type: "button", "aria-pressed": String(s === only), title: s ? STATUS[s][1] : null, on: { click: (ev) => {
        only = s; chips.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === ev.currentTarget))); draw();
      } } }, text)));
    search.addEventListener("input", () => { words = search.value.toLowerCase().split(/\s+/).filter(Boolean); draw(); });
    const active = count("fired") + count("covered");
    view.append(card(h("div.head", h("div", h("h2", `MITRE ATT&CK ${cov.release}, Enterprise`),
      h("p.muted", `Rules or models look for ${num(active)} of ${num(cov.total_techniques)} techniques. `, count("guidance") ? `${num(count("guidance"))} leave no reliable trace in logs, and ${num(count("outside"))} happen on the attacker's own systems. For both, each page shows what MITRE advises.` : "")),
    h("a.button.ghost", { href: "/api/v1/attack/navigator", download: "ala-navigator-layer.json" }, "Download Navigator layer")), search, chips, matrix));
    draw();
    void by;
  });

  function guidanceBlock(g) {
    if (!g.strategies.length) return h("p.muted", "MITRE has no detection strategy for this technique.");
    return h("div", g.strategies.map((s) => h("div", h("h4", s.name, " ", h("small.muted", s.id || "")), s.analytics.map((a) => h("details.analytic", { open: s.analytics.length < 3 },
      h("summary", h("b", a.platforms.join(", ") || "All platforms"), " ", h("small.muted", a.id || "")), h("p", a.text),
      a.logs.length ? [h("div.sect-title", "Logs to collect"), h("ul", a.logs.map(([what, name, channel]) => h("li", h("code", name), channel ? [": ", channel] : null, h("small.muted", ` (${what})`))))] : null,
      a.tune.length ? [h("div.sect-title", "Adjust to your environment"), h("ul", a.tune.map(([name, text]) => h("li", h("b", name), text ? ": " + text : "")))] : null)))),
    h("p.small.muted", g.notice));
  }

  async function technique(id, view) {
    const t = await api("/attack/techniques/" + encodeURIComponent(id));
    view.append(card(h("p", h("a", { href: "#/attack" }, "All techniques")), h("div.head", h("div", h("h2", `${t.id} ${t.name}`), h("p", t.tactics.map((x) => h("span.chip", x.name)), t.platforms.map((x) => h("span.chip", x)))),
      h("span.small", link(t.url, "Description at MITRE"))),
    t.requested !== t.id ? h("p.notice.info", `${t.requested} was replaced by ${t.id} in this release.`) : null,
    h("p", t.detections ? [`Detected ${plural(t.detections, "time")} lately, last ${ago(t.latest_detection)}. `, h("a", { href: "#/detections" }, "Open detections")] : "Not detected in your logs so far."),
    t.outside ? h("p.notice.info", "This happens on systems the attacker controls, so your own logs cannot show it. ALA does not pretend to cover it.") : null),
    card(h("h3", `Rules (${num(t.rules_total)})`), table(["Rule", "Level", "From", "State"], t.rules.map(ruleRow), "No rule detects this technique", t.outside ? "" : "Use MITRE's guidance below, and write a rule of your own under Attack patterns if your logs show it.", true)),
    card(h("h3", "What MITRE says to look for"), guidanceBlock(t.guidance)),
    ...(t.subtechniques.length ? [card(h("h3", "Sub-techniques"), h("ul.links", t.subtechniques.map((s) => h("li", h("a", { href: "#/attack/" + s.id }, `${s.id} ${s.name}`)))))] : []));
  }

  // --------------------------------------------------------------- rules
  const FROM = { builtin: "ALA", community: "SigmaHQ", yours: "Yours" };

  function ruleRow(r) {
    const state = h("span");
    const draw = () => state.replaceChildren(pill(r.disabled ? "off" : r.generates_alerts === false ? "counts only" : "on", r.disabled ? "neutral" : "ok"), " ",
      ...(A.can("rules:write") ? [h("button.ghost.small", { type: "button", on: { click: act(async () => {
        await post(`/rules/${encodeURIComponent(r.id)}/${r.disabled ? "enable" : "disable"}`, {}); r.disabled = !r.disabled; draw();
        toast(r.disabled ? "Turned off for your organisation" : "Turned on");
      }) } }, r.disabled ? "Turn on" : "Turn off")] : []));
    draw();
    return h("tr", h("td.main", h("button.linkish", { type: "button", on: { click: act(() => ruleDialog(r.id)) } }, r.title), r.correlation ? [" ", pill("combination")] : null,
      h("div.small.muted", (r.techniques || []).join(" "), r.note ? h("div", r.note) : null)), h("td", sev(r.level)), h("td.small", FROM[r.origin]), h("td.nowrap", state));
  }

  async function ruleDialog(id) {
    const r = await api(`/rules/${encodeURIComponent(id)}/details`), url = (t) => `/api/v1/rules/${encodeURIComponent(id)}/convert?target=${t}`;
    await dialog(r.title, h("div", h("p", sev(r.level), " ", (r.techniques || []).map((t) => h("a.chip", { href: "#/attack/" + t, on: { click: (ev) => ev.currentTarget.closest("dialog").close() } }, t))),
      r.description ? h("p", r.description) : null, r.note ? h("p.notice.info", r.note) : null,
      r.falsepositives.length ? [h("div.sect-title", "Can also match"), h("ul", r.falsepositives.map((x) => h("li", String(x))))] : null,
      h("details", h("summary", "Rule text (Sigma)"), h("pre", r.yaml)),
      r.correlation ? null : h("p.small", "As a search for ", [["splunk", "Splunk"], ["eql", "Elastic (EQL)"], ["esql", "Elastic (ES|QL)"], ["opensearch", "OpenSearch"], ["wazuh", "Wazuh"]].map(([t, name], i) => [i ? ", " : "", h("a", { href: url(t), target: "_blank", rel: "noopener" }, name)])),
      r.credit ? h("p.small.muted", `By ${r.credit.author}. ${r.credit.source}, ${r.credit.license}. `, link(r.credit.url, "Original rule")) : null), { ok: "Close", cancel: null, big: true });
  }

  A.addView("rules", async function (_, view) {
    const q = h("input", { type: "search", placeholder: "Search by name, technique, product or author", "aria-label": "Search rules" });
    const pick = (label, list) => h("select.inline", { "aria-label": label }, list.map(([v, text]) => h("option", { value: v }, text)));
    const from = pick("From", [["", "From anywhere"], ...Object.entries(FROM)]), level = pick("Level", [["", "Any level"], ...["critical", "high", "medium", "low", "informational"].map((x) => [x, x])]);
    const state = pick("State", [["", "On and off"], ["on", "On"], ["off", "Off"]]);
    const box = h("div"), more = h("button.ghost", { type: "button" }, "Show more"), total = h("p.small.muted", { "aria-live": "polite" }), body = h("tbody");
    let shown = 0, turn = 0;
    async function load(next) {
      const mine = ++turn;
      if (!next) shown = 0;
      const r = await api(`/rules/search?q=${encodeURIComponent(q.value)}&origin=${from.value}&level=${level.value}&state=${state.value}&limit=100&offset=${shown}`);
      if (mine !== turn) return;                       // an answer to older words
      shown += r.rows.length;
      total.textContent = `${num(r.total)} of ${num(r.all)} rules: ${num(r.origins.builtin)} from ALA, ${num(r.origins.community)} from the SigmaHQ community, ${num(r.origins.yours)} of your own. ${num(r.off)} are off.`;
      if (!next) body.replaceChildren();
      body.append(...r.rows.map(ruleRow));
      box.replaceChildren(r.total ? h("div.scroll", h("table.stack", h("thead", h("tr", ["Rule", "Level", "From", "State"].map((x) => h("th", x)))), body)) : empty("No rule fits", "Change the words or the filters."));
      more.classList.toggle("hidden", shown >= r.total);
    }
    let wait; q.addEventListener("input", () => { clearTimeout(wait); wait = setTimeout(() => load().catch((e) => toast(e.message, true)), 250); });
    for (const s of [from, level, state]) s.addEventListener("change", act(() => load()));
    more.addEventListener("click", act(() => load(true)));
    view.append(card(h("p", "Every rule that checks your logs. Turning one off affects only your organisation, and you can undo it under Change history. Write your own under ", h("a", { href: "#/patterns" }, "Attack patterns"), "."),
      h("div.row", h("div.grow", q), from, level, state), total, box, h("div.row", more)));
    await load();
  });
  void fmt;
})();
