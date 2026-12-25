/* ALA orchestrator console: ask the orchestrator, review its suggested actions (why, pros, cons, a checkbox and
   the snapshot that is taken first), the live feed, integrations (LLMs, SIEMs, webhooks, pull sources, ATT&CK
   releases, agent tokens), attack patterns, and the signed change history with rollback.
   Same rule as app.js: every log-, user- or model-derived string is inserted as text, never as markup. */
(function () {
  "use strict";
  const A = window.ALA;
  const { api, h, sev, fmt, toast } = A;
  const wide = (...kids) => h("div.scroll", h("table", ...kids));      // wide tables scroll inside their card

  // ------------------------------------------------------------- helpers
  const pill = (text, cls) => h("span.pill." + (cls || "neutral"), text);
  const num = (n) => (typeof n === "number" ? (Math.round(n * 100) / 100).toLocaleString() : (n === undefined || n === null ? "-" : String(n)));
  const section = (title, ...kids) => h("div.sect", h("div.sect-title", title), ...kids);
  const card = (...kids) => h("div.card", ...kids);
  // replaceChildren() neither flattens arrays nor skips null: this does both
  const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false && k !== ""));
  const ID_INC = /^inc-\d{8}-[0-9a-f]{6,}$/;
  const ID_CHG = /^chg-[0-9a-f]{8,}$/;

  function idLink(v) {
    const s = String(v);
    if (ID_INC.test(s)) return h("a", { href: "#/incident/" + encodeURIComponent(s) }, s);
    if (ID_CHG.test(s)) return h("a", { href: "#/changes/" + encodeURIComponent(s) }, s);
    return h("code", s);
  }

  function cell(v) {
    if (v === null || v === undefined || v === "") return h("span.muted", "-");
    if (typeof v === "object") return h("code.small", JSON.stringify(v));
    const s = String(v);
    if (ID_INC.test(s) || ID_CHG.test(s)) return idLink(s);
    if (/^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(s)) return h("span.small", fmt(s));
    return s;
  }

  function renderTable(t) {
    return h("div.tbl", h("div.small.muted", t.title || ""),
      h("table", h("thead", h("tr", (t.columns || []).map((c) => h("th", c)))),
        h("tbody", (t.rows || []).map((r) => h("tr", r.map((v) => h("td", cell(v))))))));
  }

  function csrf() {
    const m = document.cookie.match(/(?:^|;\s*)ala_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  }

  async function upload(path, file) {
    const fd = new FormData();
    fd.append("file", file);
    const res = await fetch("/api/v1" + path, { method: "POST", body: fd, credentials: "same-origin", headers: { "X-ALA-CSRF": csrf() } });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail || res.statusText));
    return body;
  }

  // errors from the API can carry {message, details}: show both, as text
  function errBox(e) {
    let text = String(e.message || e);
    try { const d = JSON.parse(text); if (d && d.message) text = d.message + (d.details ? "\n" + JSON.stringify(d.details, null, 2) : ""); } catch (x) { /* plain text */ }
    return h("pre.error", text);
  }

  function busy(btn, fn) {
    return async (ev) => {
      if (ev) ev.preventDefault();
      btn.disabled = true;
      try { await fn(); } finally { btn.disabled = false; }
    };
  }

  // ----------------------------------------------------- suggestion card
  // The orchestrator only reads. Each suggested action shows what it does, why it is suggested, its pros and
  // cons, the evidence, the exact change and what is snapshotted; it runs only after the box is ticked.
  function suggestionCard(s) {
    const box = h("div.sugg");
    function render() {
      const r = s.reason || {};
      box.className = "sugg risk-" + (r.risk || "low") + " st-" + s.status;
      const src = r.source === "llm" ? `suggested by AI (${r.model || "model"})` :
        r.source === "playbook" ? "suggested by an ALA playbook (no AI)" : "suggested by " + (r.source || "ALA");
      const pros = [...(r.pros || []), ...(r.fixed_pros || [])];
      const cons = [...(r.cons || []), ...(r.fixed_cons || [])];
      const snap = r.snapshot_of || [];
      const kids = [
        h("div.row", h("strong", r.title || s.action), pill("risk: " + (r.risk || "unknown"), "risk-" + (r.risk || "low")),
          pill(src), pill(s.status, s.status === "applied" ? "ok" : s.status === "proposed" ? "warn" : "neutral")),
        h("p.big", r.summary || ""),
        h("div.reason",
          h("div.sect-title", "Reason"),
          section("Why this is suggested", h("p.pre", r.why || "(no reason given)")),
          section("What the action does", h("p", r.effect || "")),
          (r.evidence || []).length ? section("Evidence it is based on", h("div", r.evidence.map((e) => h("span.chip", idLink(e))))) : null,
          h("div.proscons",
            h("div.pros", h("div.sect-title", "Pros"), pros.length ? h("ul", pros.map((x) => h("li", x))) : h("p.muted", "none listed")),
            h("div.cons", h("div.sect-title", "Cons"), cons.length ? h("ul", cons.map((x) => h("li", x))) : h("p.muted", "none listed"))),
          h("details", h("summary.small", "Exact change that will be made"), h("pre", JSON.stringify({ action: s.action, params: s.params }, null, 2)))),
        h("p.small.snapnote", "Snapshot first: before anything changes, ALA records the current state of " +
          (snap.length ? snap.join(", ") : "the objects involved (this action creates a new object)") +
          ", applies the change, records the new state, and signs both in the change history. " +
          (r.reversible === false ? "This change cannot be rolled back." : "You can roll it back from Change history.")),
      ];
      if (s.status === "proposed") {
        const ack = h("input", { type: "checkbox" });
        const note = h("input", { placeholder: "Note for the audit trail (optional)", maxlength: "1000" });
        const apply = h("button", { disabled: "" }, "Apply this change");
        const dismiss = h("button.ghost", "Dismiss");
        const msg = h("div");
        ack.addEventListener("change", () => { apply.disabled = !ack.checked; });
        apply.addEventListener("click", busy(apply, async () => {
          if (!ack.checked) return;
          try {
            const res = await api(`/assistant/suggestions/${encodeURIComponent(s.id)}/apply`, { method: "POST", body: JSON.stringify({ acknowledged: true, note: note.value }) });
            s = Object.assign({}, s, res.suggestion || {}, { status: "applied", change_id: (res.change || {}).id || (res.suggestion || {}).change_id });
            render();
          } catch (e) { put(msg, errBox(e)); }
        }));
        dismiss.addEventListener("click", busy(dismiss, async () => {
          try { await api(`/assistant/suggestions/${encodeURIComponent(s.id)}/dismiss`, { method: "POST", body: "{}" }); s = Object.assign({}, s, { status: "dismissed" }); render(); } catch (e) { put(msg, errBox(e)); }
        }));
        kids.push(h("label.ack", ack, h("span", " I have read why this is suggested, its pros and cons and the exact change, and I want ALA to apply it.")),
          note, h("div.row", apply, dismiss), msg, h("p.small.muted", "Expires " + fmt(s.expires_at) + ". Only you can apply it."));
      } else if (s.change_id) {
        kids.push(h("p.small", "Applied as change ", idLink(s.change_id), ": open it to see the before/after snapshots, verify the signature or roll it back."));
      }
      put(box, ...kids.filter(Boolean));
    }
    render();
    return box;
  }

  // --------------------------------------------------------- orchestrator
  function assistantMessage(r) {
    const footer = r.mode === "llm"
      ? `${r.model} via ${r.provider}${r.remote ? " (remote; user names and IPs pseudonymised)" : " (local)"}${r.confidence ? ", confidence " + r.confidence : ""}`
      : "built-in analysis (no LLM)";
    const trace = r.tool_trace || [];
    return h("div.msg.assistant",
      h("div.pre", r.answer || ""),
      (r.tables || []).map(renderTable),
      (r.cited || []).length ? h("div.small", "Based on: ", r.cited.map((c) => h("span.chip", idLink(c)))) : null,
      (r.suggestions || []).length ? h("div.suggs", h("div.sect-title", "Suggested actions: nothing changes until you tick the box and apply"), r.suggestions.map(suggestionCard)) : null,
      trace.length ? h("details", h("summary.small", `How this was answered: ${trace.length} read-only lookup(s)`),
        h("ul.small", trace.map((t) => h("li", `${t.tool} ${JSON.stringify(t.args || {})} -> ${t.rows === undefined ? "" : t.rows + " row(s)"} ${t.ms !== undefined ? t.ms + " ms" : ""}${t.error ? " - " + t.error : ""}`)))) : null,
      (r.warnings || []).map((w) => h("div.small.warn", w)),
      h("div.small.muted", `${footer} - ${r.seconds !== undefined ? r.seconds + " s - " : ""}read-only: the orchestrator never changes anything by itself`));
  }

  function tile(title, value, sub, cls) {
    return h("div.tile" + (cls ? "." + cls : ""), h("div.small.muted", title), h("div.tile-value", value), h("div.small", sub || ""));
  }

  function renderStatus(box, s) {
    const ag = s.agents || {};
    const m = (s.pipeline || {}).metrics || {};
    const llm = s.llm || {};
    const llmText = llm.source === "integration" ? `${llm.name}` : (llm.enabled ? `${llm.provider}` : "not connected");
    const llmSub = llm.source === "integration" ? `${llm.kind} ${llm.model || ""}${llm.last_test_ok === false ? " - last test FAILED" : ""}` :
      (llm.enabled ? `platform default ${llm.model || "(auto)"}` : "built-in analysis only; connect one under Integrations");
    const integ = s.integrations || {};
    put(box, 
      tile("Pipeline", (s.pipeline || {}).mode || "-", `${num(m.ala_events_total)} events${m.ala_events_per_second !== undefined ? " - " + num(m.ala_events_per_second) + " ev/s" : ""}${m.ala_parse_failures_total ? " - " + num(m.ala_parse_failures_total) + " parse failures" : ""}`),
      tile("Open incidents", String((s.incidents || {}).open ?? "-"), Object.entries((s.incidents || {}).by_severity || {}).map(([k, v]) => `${v} ${k}`).join(" - "), (s.incidents || {}).open ? "alert" : ""),
      tile("Detection", `${num((s.detection || {}).rules)} rules`, `+ ${num((s.detection || {}).patterns)} of your own - ATT&CK ${(s.detection || {}).attack_release}${(s.detection || {}).rule_errors ? " - " + s.detection.rule_errors + " rule errors" : ""}`),
      tile("LLM", llmText, llmSub, llm.last_test_ok === false ? "alert" : ""),
      tile("Integrations", `${integ.enabled ?? 0} of ${integ.total ?? 0} on`, (integ.failing || []).length ? "failing: " + integ.failing.join(", ") : "no failing tests", (integ.failing || []).length ? "alert" : ""),
      tile("Endpoint agents", String(ag.total ?? 0), !ag.total ? "none connected" : (ag.silent || ag.late || ag.unknown) ? `${ag.ok} ok - ${ag.late} late - ${ag.silent} silent` : "all reporting", ag.silent ? "alert" : ""),
      tile("Audit chain", `${num((s.audit || {}).chain_entries)} ${(s.audit || {}).chain_entries === 1 ? "entry" : "entries"}`, "hash-chained and signed"));
  }

  A.addView("orchestrator", async function (threadId, view) {
    let thread = threadId || null;
    const chat = h("div.chatlog");
    const q = h("textarea", { rows: "2", maxlength: "2000", placeholder: "Ask the orchestrator, e.g. \"what should I look at first?\", \"tell me about inc-...\", \"user:alice\", \"T1110\", \"attack coverage\", \"pipeline health\"" });
    const mode = h("select.inline", { title: "Auto uses the connected LLM when there is one" },
      h("option", { value: "auto" }, "Auto"), h("option", { value: "rules" }, "Built-in (no LLM)"), h("option", { value: "llm" }, "LLM"));
    const askBtn = h("button", "Ask");
    const threads = h("select.inline.wide", h("option", { value: "" }, "New conversation"));
    const tiles = h("div.tiles", h("p.muted", "Loading status..."));
    const feed = h("div.feed", h("p.muted.small", "New detections and incidents appear here as ALA finds them."));
    const live = pill("connecting", "neutral");
    const waiting = h("div");

    function addUser(text) { chat.appendChild(h("div.msg.user", h("div.pre", text))); }
    function scroll() { chat.scrollTop = chat.scrollHeight; }

    async function loadThreads() {
      const list = await api("/assistant/threads");
      put(threads, h("option", { value: "" }, "New conversation"),
        list.map((t) => h("option", { value: t.thread_id }, `${fmt(t.last).slice(0, 16)} - ${t.title || t.thread_id}`)));
      threads.value = thread || "";
    }

    async function loadThread(id) {
      put(chat, );
      if (!id) { chat.appendChild(h("div.msg.assistant.muted", "Ask a question about incidents, detections, users, hosts, IPs, ATT&CK techniques, coverage, pipeline health, rules, suppressions, integrations or recent changes. Answers come from read-only lookups with your own permissions; any change is only suggested, with its reasons, pros and cons, and needs your confirmation.")); return; }
      const msgs = await api("/assistant/threads/" + encodeURIComponent(id));
      for (const m of msgs) chat.appendChild(m.role === "user" ? h("div.msg.user", h("div.pre", (m.content || {}).text || "")) : assistantMessage(m.content || {}));
      scroll();
    }

    async function ask(text) {
      text = (text || q.value).trim();
      if (!text) return;
      askBtn.disabled = true;
      addUser(text);
      const pending = h("div.msg.assistant.muted", "Looking it up...");
      chat.appendChild(pending); scroll();
      try {
        const r = await api("/assistant/ask", { method: "POST", body: JSON.stringify({ question: text, thread_id: thread, mode: mode.value }) });
        const fresh = !thread;
        thread = r.thread_id;
        pending.replaceWith(assistantMessage(r));
        q.value = "";
        history.replaceState(null, "", "#/orchestrator/" + encodeURIComponent(thread));
        if (fresh) loadThreads().catch(() => {});
        if ((r.suggestions || []).length) loadWaiting().catch(() => {});
      } catch (e) { pending.replaceWith(h("div.msg.assistant", errBox(e))); }
      askBtn.disabled = false; scroll();
    }

    async function loadWaiting() {
      const list = (await api("/assistant/suggestions?status=proposed")).filter((x) => x.thread_id !== thread);
      put(waiting, list.length ? h("div", h("h3", `Waiting for your decision (${list.length})`), list.slice(0, 5).map(suggestionCard)) : "");
    }

    askBtn.addEventListener("click", () => ask());
    q.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); ask(); } });
    threads.addEventListener("change", () => { thread = threads.value || null; loadWaiting().catch(() => {}); history.replaceState(null, "", "#/orchestrator" + (thread ? "/" + encodeURIComponent(thread) : "")); loadThread(thread).catch((e) => put(chat, errBox(e))); });
    const quick = ["What should I look at first?", "Pipeline health", "ATT&CK coverage", "Recent changes", "Integrations", "Suppressions"]
      .map((t) => h("button.ghost.small", { on: { click: () => ask(t) } }, t));

    const feedItems = [];
    function addFeed(kind, d) {
      const isInc = kind === "incident";
      const item = h("div.feed-item", h("span.small.muted", fmt(d.updated_at || d.last_seen || d.created_at).slice(11, 19)), " ", sev(d.severity),
        " ", isInc ? h("a", { href: "#/incident/" + encodeURIComponent(d.id) }, d.title || d.id) :
          (d.incident_id ? h("a", { href: "#/incident/" + encodeURIComponent(d.incident_id) }, d.title || d.id) : h("span", d.title || d.id)),
        h("span.small.muted", isInc ? ` incident - score ${d.score} - ${d.status}` : ` detection - ${d.entity_type || ""}: ${d.entity_value || ""}`));
      if (!feedItems.length) put(feed, );
      feed.insertBefore(item, feed.firstChild);
      feedItems.push(item);
      while (feedItems.length > 60) feedItems.shift().remove();
    }

    view.appendChild(h("div.grid2",
      card(h("div.row", h("h2", "Ask the orchestrator"), threads, mode), h("div.row", quick), chat,
        h("div.row.askrow", q, askBtn),
        h("p.small.muted", "Read-only. It answers from ALA's data with your permissions and masking. Suggested actions show why, pros and cons, and need your tick before anything changes; each change is snapshotted, signed and can be rolled back.")),
      h("div", card(h("div.head", h("h3", "Status"), live), tiles), waiting, card(h("h3", "Live feed"), feed))));

    loadThreads().catch(() => {});
    loadThread(thread).catch((e) => put(chat, errBox(e)));
    loadWaiting().catch(() => {});
    api("/orchestrator/status").then((s) => renderStatus(tiles, s)).catch((e) => put(tiles, errBox(e)));

    if (A.can("alerts:read") && window.EventSource) {
      const es = new EventSource("/api/v1/stream");
      A.onLeave(() => es.close());
      es.addEventListener("open", () => { live.textContent = "live"; live.className = "pill ok"; });
      es.addEventListener("error", () => {
        const ended = es.readyState === EventSource.CLOSED;         // refused: the session is over, not the network
        live.textContent = ended ? "stopped" : "reconnecting"; live.className = "pill warn";
        if (ended) api("/auth/me").catch(() => {});                 // shows the sign-in page when it is
      });
      es.addEventListener("status", (e) => { try { renderStatus(tiles, JSON.parse(e.data)); } catch (x) { /* ignore */ } });
      es.addEventListener("detection", (e) => { try { addFeed("detection", JSON.parse(e.data)); } catch (x) { /* ignore */ } });
      es.addEventListener("incident", (e) => { try { addFeed("incident", JSON.parse(e.data)); } catch (x) { /* ignore */ } });
    }
  });

  // --------------------------------------------------------- integrations
  function fieldInput(f, existing) {
    const cur = existing ? (f.type === "secret" ? undefined : (existing.config || {})[f.name]) : undefined;
    const value = cur !== undefined ? cur : f.default;
    let input;
    if (f.type === "bool") {
      input = h("input", { type: "checkbox" });
      input.checked = !!value;
      return { name: f.name, type: f.type, input, node: h("label.check", input, " " + f.label, f.help ? h("div.small.muted", f.help) : null) };
    }
    if (f.type === "select") {
      input = h("select", f.options.map((o) => h("option", { value: o }, o)));
      if (value !== undefined && value !== null) input.value = value;
    } else if (f.type === "secret") {
      const set = existing && (existing.secrets_set || {})[f.name];
      const hint = set ? "stored (encrypted) - leave empty to keep" : (f.required ? "required" : "optional");
      input = f.multiline ? h("textarea.code.keyfile", { rows: "4", spellcheck: "false", autocomplete: "off", maxlength: String(f.max_length), placeholder: hint })
        : h("input", { type: "password", autocomplete: "new-password", placeholder: hint });
    } else if (f.multiline) {
      input = h("textarea", { rows: "3", spellcheck: "false", maxlength: String(f.max_length), placeholder: f.required ? "required" : "optional" });
      if (value !== undefined && value !== null) input.value = value;
    } else {
      input = h("input", { type: f.type === "int" ? "number" : "text", placeholder: f.required ? "required" : "optional" });
      if (value !== undefined && value !== null) input.value = value;
    }
    return { name: f.name, type: f.type, input, node: h("label", f.label + (f.required ? " *" : ""), input, f.help ? h("div.small.muted", f.help) : null) };
  }

  function integrationForm(spec, existing, done) {
    const name = h("input", { maxlength: "120", value: existing ? existing.name : spec.label });
    const enabled = h("input", { type: "checkbox" });
    enabled.checked = existing ? !!existing.enabled : true;
    const fields = spec.fields.map((f) => fieldInput(f, existing));
    const msg = h("div");
    const save = h("button", existing ? "Save changes" : "Add integration");
    const remoteNote = spec.group === "llm" ? h("p.small.warn", spec.kind === "llm.anthropic"
      ? "This model runs outside your network. Log data is pseudonymised (user names and IPs replaced) before it is sent, and only if you tick the box below."
      : "If the endpoint is outside your network, log data is pseudonymised before it is sent, and only if you tick the permission box.") : null;
    save.addEventListener("click", busy(save, async () => {
      const config = {}, secrets = {};
      for (const f of fields) {
        if (f.type === "secret") { if (f.input.value) secrets[f.name] = f.input.value; continue; }
        if (f.type === "bool") { config[f.name] = f.input.checked; continue; }
        if (f.input.value === "") continue;
        config[f.name] = f.type === "int" ? parseInt(f.input.value, 10) : f.input.value;
      }
      const body = { kind: spec.kind, name: name.value, config, secrets, enabled: enabled.checked };
      try {
        const r = await api(existing ? "/integrations/" + encodeURIComponent(existing.id) : "/integrations", { method: existing ? "PUT" : "POST", body: JSON.stringify(body) });
        for (const f of fields) if (f.type === "secret") f.input.value = "";
        done(r);
      } catch (e) { put(msg, errBox(e)); }
    }));
    return h("div.intform", h("h3", (existing ? "Edit " : "Add ") + spec.label), h("p.small", spec.description), remoteNote, setupHelp(spec, !existing),
      h("label", "Name", name), fields.map((f) => f.node), h("label.check", enabled, " Enabled"), h("div.row", save), msg,
      h("p.small.muted", "Credentials are encrypted with your organisation's key and are never shown again. Saving is recorded in Change history with a snapshot, so it can be rolled back."));
  }

  // what to do on the other side, with the least rights that are enough
  function setupHelp(spec, open) {
    if (!(spec.guide || []).length && !spec.policy) return null;
    const text = h("pre.policy", spec.policy || "");
    const copy = h("button.ghost.small", { type: "button", on: { click: async () => {
      try { await navigator.clipboard.writeText(spec.policy); toast("Copied"); } catch (e) { window.getSelection().selectAllChildren(text); toast("Marked: press Ctrl+C to copy"); }
    } } }, "Copy");
    return h("details.setup", open ? { open: "" } : {}, h("summary", "How to set this up at " + spec.label),
      h("ol", (spec.guide || []).map((g) => h("li", g))),
      spec.policy ? [h("div.row", h("div.sect-title", "Least rights that are enough"), copy), text] : null);
  }

  function testDetails(t) {
    const feeds = ((t || {}).details || {}).feeds || [];
    if (!feeds.length) return null;
    return h("details.small", t.ok ? {} : { open: "" }, h("summary", `${feeds.filter((f) => f.ok).length} of ${feeds.length} logs can be read`),
      h("ul.feeds", feeds.map((f) => h("li", pill(f.ok ? "OK" : "FAILED", f.ok ? "ok" : "bad"), " ", f.feed, f.ok ? null : h("div.muted", f.message)))));
  }

  A.addView("integrations", async function (_, view) {
    const [cat, list] = await Promise.all([api("/integrations/catalog"), api("/integrations")]);
    const kinds = Object.fromEntries(cat.kinds.map((k) => [k.kind, k]));
    const canWrite = A.can("connectors:write");
    const formBox = h("div");
    const groups = { cloud: "Read logs from clouds and cloud services", input: "Read logs from a SIEM or indexer", output: "Send alerts to (SIEM, SOAR, webhooks)",
      siem: "Create dashboards and alert rules in", llm: "AI models (local or API)" };
    const notes = { cloud: "Connect as many vendors and accounts as you like. ALA signs in with read-only rights, reads audit and security logs, and refuses every other call.",
      siem: "Needs an account that may write dashboards and rules. After connecting, choose what to create under SIEM dashboards." };

    function showForm(spec, existing) {
      put(formBox, card(integrationForm(spec, existing, (r) => {
        put(formBox, card(h("p", `Saved ${r.name} (change `, idLink(r.change_id), "). Use Test to check the connection."), h("button.ghost", { on: { click: () => A.route() } }, "Back to the list")));
        A.route();
      })));
      formBox.scrollIntoView({ behavior: "smooth" });
    }

    function row(r) {
      const spec = kinds[r.kind] || { label: r.kind, fields: [] };
      const lt = r.last_test;
      const status = lt ? h("div", pill(lt.ok ? "OK" : "FAILED", lt.ok ? "ok" : "bad"), h("div.small", lt.message), testDetails(lt), h("div.small.muted", fmt(lt.at))) : h("span.muted.small", "not tested");
      const out = h("div.small");
      const actions = canWrite ? h("div.row",
        h("button.ghost.small", { on: { click: async (ev) => { ev.target.disabled = true; out.textContent = "testing..."; try { const t = await api(`/integrations/${encodeURIComponent(r.id)}/test`, { method: "POST" }); put(out, pill(t.ok ? "OK" : "FAILED", t.ok ? "ok" : "bad"), " " + t.message + ` (${t.ms} ms)`, testDetails(t)); } catch (e) { put(out, errBox(e)); } ev.target.disabled = false; } } }, "Test"),
        h("button.ghost.small", { on: { click: async () => { try { await api(`/integrations/${encodeURIComponent(r.id)}/enabled`, { method: "POST", body: JSON.stringify({ enabled: !r.enabled }) }); A.route(); } catch (e) { put(out, errBox(e)); } } } }, r.enabled ? "Disable" : "Enable"),
        h("button.ghost.small", { on: { click: () => showForm(spec, r) } }, "Edit"),
        h("button.ghost.small.dangertext", { on: { click: async () => { if (!await A.confirmed(`Delete ${r.name}?`, (r.kind.startsWith("siem.") ? "The dashboards, alerts and rules ALA made in this SIEM stay there. To take them out, first use \"Remove everything ALA made here\" on the SIEM dashboards page. " : "") + "A snapshot is kept, so it can be restored from Change history.", "Delete", true)) return; try { await api(`/integrations/${encodeURIComponent(r.id)}`, { method: "DELETE" }); A.route(); } catch (e) { put(out, errBox(e)); } } } }, "Delete")) : null;
      return h("tr", h("td", h("strong", r.name), h("div.small.muted", spec.label)),
        h("td", pill(r.enabled ? "on" : "off", r.enabled ? "ok" : "neutral")),
        h("td.small", Object.entries(r.config || {}).filter(([k]) => !["allow_remote", "verify_tls"].includes(k)).map(([k, v]) => h("div", `${k}: ${v}`)),
          Object.entries(r.secrets_set || {}).map(([k, v]) => h("div.muted", `${k}: ${v ? "stored" : "not set"}`))),
        h("td", status), h("td", actions, out));
    }

    const sections = Object.entries(groups).map(([g, title]) => {
      const rows = list.filter((r) => (kinds[r.kind] || {}).group === g);
      const add = canWrite ? h("div.row", cat.kinds.filter((k) => k.group === g).map((k) => h("button.ghost.small", { title: k.description, on: { click: () => showForm(k, null) } }, "+ " + k.label))) : null;
      return card(h("h3", title), notes[g] ? h("p.small.muted", notes[g]) : null, rows.length ? wide(h("thead", h("tr", ["Integration", "State", "Settings", "Last test", ""].map((x) => h("th", x)))), h("tbody", rows.map(row))) : h("p.muted", "None yet."), add);
    });

    view.append(card(
      h("p", "Connect clouds, SIEMs, SOAR, webhooks and AI models. Every change here is recorded with a before/after snapshot and can be rolled back."),
      h("p.small.muted", `Targets are checked against SSRF rules (cloud metadata and link-local addresses are always refused${cat.allow_private_targets ? "; private network addresses are allowed on this platform" : "; private network addresses are refused on this platform"}). Remote LLMs ${cat.remote_llms_allowed ? "are allowed after an explicit opt-in, always with pseudonymisation" : "are disabled by the platform operator"}.`)),
    ...sections, formBox);

    // ATT&CK releases
    try {
      const rel = await api("/attack/releases");
      const out = h("div");
      const fileIn = h("input", { type: "file", accept: ".json,application/json" });
      const updBtn = h("button", "Update from MITRE");
      const upBtn = h("button.ghost", "Import file");
      updBtn.addEventListener("click", busy(updBtn, async () => {
        put(out, h("p.small", "Downloading the Enterprise ATT&CK bundle from MITRE's GitHub (about 50 MB)..."));
        try { const r = await api("/attack/update-from-mitre", { method: "POST" }); put(out, h("p", `Now on ATT&CK ${r.active} (was ${r.previous}): ${r.techniques} techniques, ${r.tactics} tactics, ${r.revoked} revoked, ${r.deprecated} deprecated.`)); } catch (e) { put(out, errBox(e)); }
      }));
      upBtn.addEventListener("click", busy(upBtn, async () => {
        if (!fileIn.files.length) { put(out, h("p.error", "Choose a STIX bundle first.")); return; }
        try { const r = await upload("/attack/import", fileIn.files[0]); put(out, h("p", `Now on ATT&CK ${r.active} (was ${r.previous}): ${r.techniques} techniques.`)); } catch (e) { put(out, errBox(e)); }
      }));
      view.append(card(h("h3", "MITRE ATT&CK framework"),
        h("p", `Active release: ATT&CK ${rel.active}. Installed: ${rel.installed.join(", ")}.`),
        rel.can_update && A.can("attack:update") ? h("div", h("div.row", updBtn, h("span.small.muted", "downloads from " + rel.mitre_url)), h("div.row", fileIn, upBtn),
          h("p.small.muted", "Use Import for an offline copy of enterprise-attack.json. The newest installed release becomes active for every rule and report; the change is written to the audit trail.")) :
          h("p.small.muted", "A platform administrator updates ATT&CK releases (they are shared by every organisation)."), out));
    } catch (e) { /* no attack:read */ }

    // endpoint agents (heartbeats)
    if (A.can("health:read")) {
      const agents = await api("/agents").catch(() => []);
      const tone = { ok: "ok", late: "warn", silent: "bad" };
      const bytes = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? (n / 1024).toFixed(0) + " KB" : (n || 0) + " B";
      const trouble = (a) => [
        a.spool_files ? `${a.spool_files} batches (${bytes(a.spool_bytes)}) waiting to be sent` : "",
        a.rejected_batches ? `${num(a.rejected_batches)} batches refused` : "",
        a.dropped_lines ? `${num(a.dropped_lines)} lines dropped` : "",
        ...(a.files || []).filter((f) => f.error).map((f) => `${f.path}: ${f.error}`),
      ].filter(Boolean);
      view.append(card(h("h3", "Endpoint agents"),
        agents.length ? h("div.tbl", h("table", h("thead", h("tr", ["Agent", "State", "Last heartbeat", "Collecting", "Lines sent", "Problems"].map((x) => h("th", x)))),
          h("tbody", agents.map((a) => h("tr",
            h("td", h("b", a.agent), h("div.small.muted", [a.hostname, a.os, a.version ? "v" + a.version : ""].filter(Boolean).join(" - "))),
            h("td", pill(a.state, tone[a.state] || "neutral")),
            h("td.small", fmt(a.last_seen), h("div.muted", `every ${a.interval_s || "?"} s`)),
            h("td.small", (a.files || []).slice(0, 6).map((f) => h("div", f.path)), (a.files || []).length > 6 ? h("div.muted", `and ${a.files.length - 6} more`) : null, (a.listeners || []).map((l) => h("div", l))),
            h("td", num(a.shipped_lines)),
            h("td.small", trouble(a).length ? trouble(a).map((t) => h("div.warn", t)) : "none")))))) :
          h("p.muted", "No agent has reported yet. Create an API token with the role Log shipper and start clients/go/ala-agent with it on each machine."),
        h("p.small.muted", "An agent is late after 2 missed heartbeats and silent after 5. A silent agent also shows when you ask the orchestrator about silent sources.")));
    }

  });

  // ------------------------------------------------------- attack patterns
  const TEMPLATE = `title: Root login over SSH from outside
id: my-root-ssh-login
status: experimental
description: A successful SSH login as root from an address outside the internal ranges.
logsource: {product: linux, service: sshd}
detection:
  selection:
    user.name: root
    event.action: ssh-login
    event.outcome: success
  internal:
    source.ip|cidr: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
  condition: selection and not internal
level: high
tags: [attack.initial_access, attack.t1078.003]
ala:
  entity: user
`;

  function checkResult(r) {
    if (!r) return "";
    return h("div",
      h("div.row", pill(r.valid ? "valid" : "invalid", r.valid ? "ok" : "bad"), r.kind ? pill(r.kind) : null, r.level ? pill("level " + r.level) : null, r.rule_id ? h("code", r.rule_id) : null),
      (r.problems || []).map((p) => h("div.error.small", typeof p === "string" ? p : JSON.stringify(p))),
      (r.warnings || []).map((w) => h("div.warn.small", w)),
      (r.techniques || []).length ? h("div", h("span.small.muted", "ATT&CK: "), r.techniques.map((t) => h("span.chip", `${t.id} ${t.name || ""}`)), (r.tactics || []).map((t) => h("span.chip", t))) : null,
      r.queries ? h("details", h("summary.small", "The same rule for your SIEM (Splunk, Elastic, OpenSearch, Wazuh)"), Object.entries(r.queries).map(([k, v]) => h("div", h("div.small.muted", k), h("pre", v)))) : null);
  }

  A.addView("patterns", async function (_, view) {
    const canWrite = A.can("rules:write");
    let editing = null;
    const editor = h("textarea.code", { rows: "22", spellcheck: "false" });
    editor.value = TEMPLATE;
    const out = h("div");
    const editingLabel = h("span.small.muted", "New pattern");
    const desc = h("input", { placeholder: "Describe the attack pattern in words; the connected LLM drafts the Sigma rule", maxlength: "2000" });

    const btn = (label, cls, fn) => { const b = h("button" + (cls || ""), label); b.addEventListener("click", busy(b, fn)); return b; };
    const check = btn("Check", ".ghost", async () => { try { put(out, checkResult(await api("/patterns/check", { method: "POST", body: JSON.stringify({ yaml: editor.value }) }))); } catch (e) { put(out, errBox(e)); } });
    const dry = btn("Test on recent events", ".ghost", async () => {
      try {
        const r = await api("/patterns/dry-run", { method: "POST", body: JSON.stringify({ yaml: editor.value, limit: 5000 }) });
        put(out, h("p", `Scanned ${r.events_scanned} recent events: ${r.matches} match(es).`), r.note ? h("p.warn", r.note) : null,
          r.sample.length ? renderTable({ title: "Matching events (sample)", columns: ["id", "ts", "host", "user", "action"], rows: r.sample.map((s) => [s.id, s.ts, s.host, s.user, s.action]) }) : null);
      } catch (e) { put(out, errBox(e)); }
    });
    const save = (status) => btn(status === "enabled" ? "Save and enable" : "Save as draft", status === "enabled" ? "" : ".ghost", async () => {
      try {
        const r = await api(editing ? "/patterns/" + encodeURIComponent(editing) : "/patterns", { method: editing ? "PUT" : "POST", body: JSON.stringify({ yaml: editor.value, status }) });
        put(out, h("p", `Saved ${r.rule_id} v${r.version} as ${r.status} (change `, idLink(r.change_id), ")." + (status === "enabled" ? " It is active for new events within seconds." : "")));
        editing = r.id; editingLabel.textContent = `Editing ${r.rule_id} (v${r.version})`;
        loadMine();
      } catch (e) { put(out, errBox(e)); }
    });
    const draft = btn("Draft with AI", ".ghost", async () => {
      put(out, h("p.small", "Drafting..."));
      try {
        const r = await api("/patterns/draft", { method: "POST", body: JSON.stringify({ description: desc.value }) });
        editor.value = r.yaml; editing = null; editingLabel.textContent = "New pattern (AI draft - review before saving)";
        put(out, h("p.advisory.pad", h("strong", "AI draft (advisory). "), r.explanation || "", h("div.small.muted", `${r.model} via ${r.provider}`)), (r.warnings || []).map((w) => h("p.warn", w)), checkResult(r.check));
      } catch (e) { put(out, errBox(e)); }
    });

    const mineBox = h("div");
    async function loadMine() {
      const rows = await api("/patterns");
      put(mineBox, rows.length ? wide(h("thead", h("tr", ["Pattern", "Status", "Version", "Updated", ""].map((x) => h("th", x)))),
        h("tbody", rows.map((r) => h("tr", h("td", h("strong", r.rule_id), h("div.small", r.title)), h("td", pill(r.status, r.status === "enabled" ? "ok" : "neutral")), h("td", "v" + r.version), h("td.small", fmt(r.updated_at) + " by " + r.updated_by),
          h("td", h("div.row",
            h("button.ghost.small", { on: { click: () => { editor.value = r.yaml; editing = r.id; editingLabel.textContent = `Editing ${r.rule_id} (v${r.version})`; put(out, ); editor.scrollIntoView({ behavior: "smooth" }); } } }, "Edit"),
            canWrite ? h("button.ghost.small", { on: { click: async () => { try { await api(`/patterns/${encodeURIComponent(r.id)}/status`, { method: "POST", body: JSON.stringify({ status: r.status === "enabled" ? "disabled" : "enabled" }) }); loadMine(); } catch (e) { put(out, errBox(e)); } } } }, r.status === "enabled" ? "Disable" : "Enable") : null,
            canWrite ? h("button.ghost.small.dangertext", { on: { click: async () => { if (!await A.confirmed(`Delete ${r.rule_id}?`, "A snapshot is kept, so it can be restored from Change history.", "Delete", true)) return; try { await api(`/patterns/${encodeURIComponent(r.id)}`, { method: "DELETE" }); loadMine(); } catch (e) { put(out, errBox(e)); } } } }, "Delete") : null)))))) :
        h("p.muted", "No patterns of your own yet. Write one on the left, or describe it and let the connected LLM draft it."));
    }

    view.append(h("div.grid2",
      card(h("div.row", h("h2", "Attack pattern editor"), editingLabel),
        h("p.small.muted", "Sigma rules (YAML) with ATT&CK tags. Your patterns apply only to your organisation and run alongside the built-in rules; saving hot-reloads detection without a restart."),
        A.can("llm:use") && canWrite ? h("div.row", desc, draft) : null,
        editor, h("div.row", check, canWrite ? dry : null, canWrite ? save("draft") : null, canWrite ? save("enabled") : null,
          h("button.ghost", { on: { click: () => { editor.value = TEMPLATE; editing = null; editingLabel.textContent = "New pattern"; put(out, ); } } }, "New")), out),
      card(h("h3", "Your patterns"), mineBox)),
    card(h("p", h("a", { href: "#/rules" }, "See all detection rules"), " to search the built-in and community rules and to turn single rules off.")));
    loadMine();
  });

  // ---------------------------------------------------------- change history
  function originPill(o) {
    return pill(o === "assistant" ? "orchestrator suggestion" : o === "rollback" ? "rollback" : "manual", o === "assistant" ? "warn" : o === "rollback" ? "neutral" : "neutral");
  }

  function valueText(v) {
    if (v === null || v === undefined) return h("span.muted", "(none)");
    if (typeof v === "object") return h("pre.small", JSON.stringify(v, null, 2));
    return String(v);
  }

  // "siem:int-0b68.../view/ala_default_overview" is hard to read: only the part that names the object is shown
  const objectName = (key) => h("code", { title: key }, key.startsWith("siem:") ? key.split("/").slice(1).join("/ ") : key);

  function diffTable(diff) {
    const rows = [];
    for (const d of diff || []) {
      const b = d.before, a = d.after;
      if (b && a && typeof b === "object" && typeof a === "object" && !Array.isArray(b)) {
        const keys = Array.from(new Set([...Object.keys(b), ...Object.keys(a)]));
        for (const k of keys) {
          const changed = JSON.stringify(b[k]) !== JSON.stringify(a[k]);
          rows.push(h("tr" + (changed ? ".changed" : ""), h("td", objectName(d.object)), h("td", k), h("td", valueText(b[k])), h("td", valueText(a[k]))));
        }
      } else {
        rows.push(h("tr.changed", h("td", objectName(d.object)), h("td", b ? (a ? "(object)" : "removed") : "created"), h("td", valueText(b)), h("td", valueText(a))));
      }
    }
    return h("table.diff", h("thead", h("tr", ["Object", "Field", "Before (snapshot)", "After"].map((x) => h("th", x)))), h("tbody", rows));
  }

  async function changeDetail(id, view) {
    const c = await api("/changes/" + encodeURIComponent(id));
    const r = c.reason || {};
    const box = card(
      h("div.row", h("h2", c.summary || c.action), originPill(c.origin), pill(c.status, c.status === "applied" ? "ok" : c.status === "failed" ? "bad" : "neutral"),
        pill(c.signature_valid ? "signature valid" : "SIGNATURE INVALID", c.signature_valid ? "ok" : "bad")),
      h("p.small.muted", `${fmt(c.ts)} - by ${c.actor} - action ${c.action} - ${c.id}`),
      c.rollback_of ? h("p", "This change rolled back ", idLink(c.rollback_of), ".") : null,
      c.rolled_back_by ? h("p.warn", "Rolled back by ", idLink(c.rolled_back_by), ".") : null,
      c.suggestion_id || r.effect ? h("div.reason", h("div.sect-title", "Reason shown when it was applied"),
        r.why ? section("Why", h("p.pre", r.why)) : null, r.effect ? section("What the action does", h("p", r.effect)) : null,
        (r.pros || r.fixed_pros) ? h("div.proscons", h("div.pros", h("div.sect-title", "Pros"), h("ul", [...(r.pros || []), ...(r.fixed_pros || [])].map((x) => h("li", x)))),
          h("div.cons", h("div.sect-title", "Cons"), h("ul", [...(r.cons || []), ...(r.fixed_cons || [])].map((x) => h("li", x))))) : null,
        r.note ? section("Analyst note", h("p.pre", r.note)) : null,
        h("p.small.muted", `${c.suggestion_id ? `Suggestion ${c.suggestion_id}${r.model ? " - model " + r.model : ""}; t` : "T"}he confirmation box was ticked: ${c.acknowledged ? "yes" : "no"}`)) :
        (r.why ? section("Reason", h("p.pre", r.why)) : null),
      (r.notes || []).map((n) => h("p.notice.info", n)),
      h("h3", "Before and after"), diffTable(c.diff),
      h("details", h("summary.small", "Parameters and snapshot hashes"), h("pre", JSON.stringify({ params: c.params, before_sha256: c.before_sha256, after_sha256: c.after_sha256 }, null, 2))),
      h("div.row", h("a", { href: `/api/v1/changes/${encodeURIComponent(c.id)}/export`, download: c.id + ".json" }, "Export signed record (JSON, for forensics)"),
        h("a", { href: "#/changes" }, "Back to the history")));
    view.appendChild(box);

    if (c.status === "applied") {
      const reason = h("textarea", { rows: "2", maxlength: "2000", placeholder: "Why roll back? (recorded in the audit trail)" });
      const ack = h("input", { type: "checkbox" });
      const go = h("button.danger", { disabled: "" }, "Roll back");
      const msg = h("div");
      ack.addEventListener("change", () => { go.disabled = !ack.checked; });
      go.addEventListener("click", busy(go, async () => {
        try { const rb = await api(`/changes/${encodeURIComponent(c.id)}/rollback`, { method: "POST", body: JSON.stringify({ reason: reason.value, acknowledged: ack.checked }) }); location.hash = "#/changes/" + encodeURIComponent(rb.id); } catch (e) { put(msg, errBox(e)); }
      }));
      view.appendChild(card(h("h3", "Roll back"),
        (c.conflicts || []).length ? h("div", h("p.warn", "These objects changed after this change; roll back the later changes first, or edit them by hand:"), h("pre", JSON.stringify(c.conflicts, null, 2))) :
          h("p", "Restores the fields this change touched to the before-snapshot above. Nothing else is changed, and the rollback is itself recorded, signed and reversible."),
        reason, h("label.ack", ack, h("span", " I have checked the before/after snapshot and want to restore the before state.")), h("div.row", go), msg));
    }
  }

  A.addView("changes", async function (id, view) {
    if (id) return changeDetail(id, view);
    const action = h("select", h("option", { value: "" }, "All actions"));
    const q = h("input", { placeholder: "Object id, e.g. inc-... or a rule id" });
    const tbody = h("tbody");
    try {
      const acts = await api("/assistant/actions");
      for (const a of acts) action.appendChild(h("option", { value: a.action }, a.title));
      for (const a of ["pattern.save", "pattern.set_status", "pattern.delete", "integration.save", "integration.set_enabled", "integration.delete", "siem.deploy", "siem.remove", "rollback"]) action.appendChild(h("option", { value: a }, a));
    } catch (e) { /* the filter is optional */ }
    async function load() {
      const rows = await api(`/changes?limit=200&action=${encodeURIComponent(action.value)}&q=${encodeURIComponent(q.value)}`);
      put(tbody, ...(rows.length ? rows.map((c) => h("tr.click", { on: { click: () => { location.hash = "#/changes/" + encodeURIComponent(c.id); } } },
        h("td.small", fmt(c.ts)), h("td", c.actor), h("td", originPill(c.origin)), h("td", c.summary), h("td", pill(c.status, c.status === "applied" ? "ok" : c.status === "failed" ? "bad" : "neutral")),
        h("td", pill(c.signature_valid ? "valid" : "INVALID", c.signature_valid ? "ok" : "bad")))) : [h("tr", h("td", { colspan: "6" }, "No changes recorded yet."))]));
    }
    action.addEventListener("change", load); q.addEventListener("change", load);
    view.appendChild(card(h("div.row", action, q),
      h("p.small.muted", "Every change made from the GUI, the API or an applied orchestrator suggestion: who, when, why, the before/after snapshots and an Ed25519 signature. Open one to compare snapshots, export it for forensics or roll it back."),
      wide(h("thead", h("tr", ["When", "Who", "Origin", "Change", "Status", "Signature"].map((x) => h("th", x)))), tbody)));
    await load();
  });
})();
