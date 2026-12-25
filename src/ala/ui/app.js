/* ALA analyst UI: sign-in, navigation, shared building blocks, and the monitoring pages. All log-derived text is
   rendered with textContent (never innerHTML): log lines are attacker-controlled and must not become markup in an
   analyst's browser. Hiding a control is only a courtesy: the API checks every request. */
(function () {
  "use strict";
  const $ = (sel) => document.querySelector(sel);
  const view = $("#view");
  let me = null;

  function csrf() {
    const m = document.cookie.match(/(?:^|;\s*)ala_csrf=([^;]+)/);
    return m ? decodeURIComponent(m[1]) : "";
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (opts.method && opts.method !== "GET") headers["X-ALA-CSRF"] = csrf();
    const res = await fetch("/api/v1" + path, Object.assign({}, opts, { headers, credentials: "same-origin" }));
    if (res.status === 401) { showLogin(); throw new Error("Please sign in"); }
    const ct = res.headers.get("content-type") || "";
    const body = ct.includes("json") ? await res.json() : await res.text();
    if (res.ok) return body;
    // the administrator changed something while this page was open: a new password or two-factor sign-in is needed now
    if (res.status === 403 && /own password|multi-factor/.test(String(body.detail))) setTimeout(boot, 0);
    const d = body && body.detail;
    throw new Error(!d ? res.statusText : typeof d === "string" ? sentence(d) : Array.isArray(d) ? d.map(problem).join("; ") : JSON.stringify(d));
  }
  const post = (path, body, method) => api(path, { method: method || "POST", body: JSON.stringify(body || {}) });
  const sentence = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const plural = (n, one, many) => `${Number(n || 0).toLocaleString()} ${n === 1 ? one : many || one + "s"}`;
  const problem = (e) => `${(e.loc || []).slice(1).join(" ").replace(/_/g, " ")}: ${e.msg}`;

  // tiny DOM builder: h("div.class", {attrs}, ...children) ; strings become text nodes
  function h(spec, attrs, ...kids) {
    const [tag, ...classes] = spec.split(".");
    const e = document.createElement(tag || "div");
    if (classes.length) e.className = classes.join(" ");
    if (attrs && (typeof attrs !== "object" || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
    for (const k in (attrs || {})) {
      if (attrs[k] === null || attrs[k] === undefined || attrs[k] === false) continue;
      if (k === "on") for (const ev in attrs.on) e.addEventListener(ev, attrs.on[ev]);
      else if (k === "text") e.textContent = attrs[k];
      else e.setAttribute(k, attrs[k] === true ? "" : attrs[k]);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false) continue;
      e.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return e;
  }
  const SVG = "http://www.w3.org/2000/svg";
  function svg(tag, attrs, ...kids) {
    const e = document.createElementNS(SVG, tag);
    for (const k in (attrs || {})) e.setAttribute(k, attrs[k]);
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined) e.append(kid);
    return e;
  }
  const icon = (name) => svg("svg", { class: "ico", "aria-hidden": "true" }, svg("use", { href: "#i-" + name }));
  const sev = (s) => h("span.sev." + (s || "low"), s || "low");
  const fmt = (t) => t ? String(t).replace("T", " ").replace(/\.\d+Z$/, "Z") : "";
  function ago(t) {
    const s = (Date.now() - Date.parse(t)) / 1000;
    if (!t || isNaN(s)) return "never";
    const [n, unit] = s < 60 ? [0, ""] : s < 3600 ? [s / 60, "minute"] : s < 86400 ? [s / 3600, "hour"] : s < 86400 * 60 ? [s / 86400, "day"] : [s / 2592000, "month"];
    return unit ? `${Math.round(n)} ${unit}${Math.round(n) === 1 ? "" : "s"} ago` : "just now";
  }
  const clear = () => { while (view.firstChild) view.removeChild(view.firstChild); };
  const broken = (e) => h("div.card", h("h2", "This page could not be loaded"), h("p.error", String(e.message || e)), h("button.ghost", { type: "button", on: { click: route } }, "Try again"));
  const empty = (title, text) => h("div.empty", icon("empty"), h("b", title), text ? h("span", text) : null);
  // stack: on a phone every row becomes a small card instead of a table that scrolls sideways
  function table(heads, rows, title, text, stack) {
    if (!rows.length) return empty(title || "Nothing here yet", text);
    return h("div.scroll", h("table" + (stack ? ".stack" : ""), h("thead", h("tr", heads.map((x) => h("th", x)))), h("tbody", rows)));
  }

  // ------------------------------------------------- messages and dialogs
  function toast(text, bad) {
    const t = h("div.toast" + (bad ? ".bad" : ""), h("span", text), h("button.icon", { type: "button", "aria-label": "Close", on: { click: () => t.remove() } }, icon("close")));
    $("#toasts").appendChild(t);
    setTimeout(() => t.remove(), bad ? 12000 : 5000);
  }
  // for buttons: no second click while it runs, and a refusal is shown instead of lost
  const act = (fn) => async (ev) => {
    const b = ev && ev.currentTarget;
    if (b) b.disabled = true;
    try { await fn(ev); } catch (e) { toast(e.message, true); } finally { if (b) b.disabled = false; }
  };
  /* Resolves to what submit() returned, or null when it was closed. submit() may throw: the message is shown inside. */
  function dialog(title, body, { ok = "OK", cancel = "Cancel", danger, big, submit } = {}) {
    return new Promise((resolve) => {
      let result = null;
      const said = h("p.error", { role: "alert" });
      const go = h("button" + (danger ? ".danger" : ""), { type: "submit" }, ok);
      const form = h("form", { novalidate: true }, h("h2", { id: "dlg-title" }, title), body, said,
        h("div.buttons", cancel ? h("button.ghost", { type: "button", on: { click: () => d.close() } }, cancel) : null, go));
      const d = h("dialog" + (big ? ".large" : ""), { "aria-labelledby": "dlg-title" }, form);
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault(); said.textContent = ""; go.disabled = true;
        try { result = submit ? await submit(form) : true; if (result === undefined) result = true; d.close(); } catch (e) { said.textContent = e.message; } finally { go.disabled = false; }
      });
      d.addEventListener("close", () => { d.remove(); resolve(result); });
      document.body.appendChild(d); d.showModal();
      const first = form.querySelector("input:not([type=checkbox]), select, textarea"); if (first) first.focus();
    });
  }
  const confirmed = (title, text, ok, danger) => dialog(title, h("p", text), { ok, danger });
  function askText(title, label, { ok = "Save", min = 1, max = 2000, text } = {}) {
    const input = h("textarea", { rows: 3, maxlength: max });
    return dialog(title, [text ? h("p", text) : null, h("label", label, input)], { ok, submit: () => {
      if (input.value.trim().length < min) throw new Error(min > 1 ? `Write at least ${min} characters.` : "Fill this in first.");
      return input.value.trim();
    } });
  }
  function secret(value) {
    return h("div.secretbox", h("code", value), h("button.ghost.small", { type: "button", on: { click: async (ev) => {
      const b = ev.currentTarget;
      try { await navigator.clipboard.writeText(value); b.lastChild.textContent = "Copied"; } catch (e) { toast("Copying is blocked here: select the text and copy it", true); }
    } } }, icon("copy"), h("span", "Copy")));
  }

  // ---------------------------------------------------------------- auth
  let options = { setup_required: false, signup: "off", mode: "single", password_min_length: 12 };
  let temporary = null;                     // the temporary password that was just typed, so it is not asked for twice
  function gate(name) {                     // shows one of the pages for people who are not (fully) signed in
    document.body.classList.remove("app", "menu-open"); leave();
    for (const x of ["#topbar", "#sidebar", "#shade", "#view"]) $(x).classList.add("hidden");
    clear(); forgetMfaKey(); $("#newpw-form").reset();
    document.querySelectorAll("dialog").forEach((d) => d.close());
    $("#toasts").replaceChildren();        // messages for one person are not for the next one at this screen
    $("#gate").classList.remove("hidden");
    for (const x of ["login", "newpw", "mfa"]) $("#" + x).classList.toggle("hidden", x !== name);
    $("#gate-out").classList.toggle("hidden", name === "login");
    document.title = "AI Log Analyzer";
  }

  async function showLogin() {
    const first = $("#login").classList.contains("hidden") || $("#gate").classList.contains("hidden");
    me = null; temporary = null;
    if (!first) return;
    gate("login");
    try { options = await (await fetch("/api/v1/auth/options")).json(); } catch (e) { /* the form still works */ }
    loginPage();
    $("#login-form").username.focus();
  }

  function loginPage() {
    const setup = options.setup_required, closed = options.signup === "off" && !setup;
    document.querySelectorAll("#login .org").forEach((x) => x.classList.toggle("hidden", options.mode !== "multi"));
    $("#setup-row").classList.toggle("hidden", !setup);
    $("#login-tabs").classList.toggle("hidden", closed); $("#login-title").classList.toggle("hidden", !closed);
    $("#login-help").classList.toggle("hidden", setup);
    $("#tab-signup").textContent = setup ? "First administrator" : "Ask for an account";
    $("#signup-form").querySelector("button").textContent = setup ? "Create administrator" : "Send request";
    $("#signup-intro").textContent = setup
      ? "This server has no accounts yet. Create the administrator with the setup code shown in the server's terminal or log. After that, only administrators create accounts."
      : "An administrator approves your request and chooses your role before you can sign in.";
    rules();
    tab(setup ? "signup" : "signin");
  }

  function tab(name) {
    const up = name === "signup";
    $("#login-form").classList.toggle("hidden", up); $("#signup-form").classList.toggle("hidden", !up);
    $("#tab-signin").setAttribute("aria-selected", String(!up)); $("#tab-signup").setAttribute("aria-selected", String(up));
    $("#login-error").textContent = ""; $("#signup-error").textContent = "";
  }
  $("#tab-signin").addEventListener("click", () => tab("signin"));
  $("#tab-signup").addEventListener("click", () => { $("#signup-done").classList.add("hidden"); tab("signup"); });
  document.querySelectorAll(".show-pw").forEach((box) => box.addEventListener("change", () => {
    box.closest("form").querySelectorAll("[name=password], [name=repeat], [name=current]").forEach((i) => { i.type = box.checked ? "text" : "password"; });
  }));

  // Hints while typing. The server applies its own policy to every password.
  function passwordHints(box, pw, repeat, username) {
    const name = (username || "").toLowerCase();
    const list = [[`at least ${options.password_min_length} characters`, pw.length >= options.password_min_length],
      ["at least 5 different characters", new Set(pw).size >= 5],
      ["does not contain your username", !!pw && !(name && pw.toLowerCase().includes(name))],
      ["both passwords are the same", !!pw && pw === repeat]];
    box.replaceChildren(...list.map(([text, ok]) => h("li" + (ok ? ".ok" : ""), (ok ? "\u2713 " : "\u2022 ") + text)));
    return list.every(([, ok]) => ok);
  }
  const rules = () => { const f = $("#signup-form"); return passwordHints($("#pw-rules"), f.password.value, f.repeat.value, f.username.value); };
  $("#signup-form").addEventListener("input", rules);

  $("#signup-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const form = ev.target, f = new FormData(form), error = $("#signup-error"), button = form.querySelector("button");
    error.textContent = "";
    if (!f.get("username") || !f.get("email")) { error.textContent = "Fill in the username and e-mail address."; return; }
    if (!rules()) { error.textContent = "The password does not meet the rules above."; return; }
    const body = { username: f.get("username").trim(), email: f.get("email").trim(), password: f.get("password"),
      tenant: f.get("tenant") || null, setup_code: f.get("setup_code") || null };
    button.disabled = true;
    try {
      const res = await fetch("/api/v1/auth/signup", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body), credentials: "same-origin" });
      const data = await res.json();
      if (!res.ok) throw new Error(typeof data.detail === "string" ? sentence(data.detail) : "Check the form and try again.");
      form.reset(); form.querySelectorAll("[name=password], [name=repeat]").forEach((i) => { i.type = "password"; });
      if (data.status === "created") { options.setup_required = false; loginPage(); }
      $("#signup-done").textContent = data.message; $("#signup-done").classList.remove("hidden");
      tab("signin"); $("#login-form").username.value = body.username; $("#login-form").password.focus();
    } catch (e) { error.textContent = e.message; } finally { button.disabled = false; rules(); }
  });

  $("#login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target), button = ev.target.querySelector("button"), form = ev.target;
    const body = { username: f.get("username"), password: f.get("password"), tenant: f.get("tenant") || null,
      totp: f.get("totp") || null };
    $("#login-error").textContent = ""; button.disabled = true;
    try {
      const res = await fetch("/api/v1/auth/login", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body), credentials: "same-origin" });
      const data = await res.json();
      if (!res.ok) throw new Error(typeof data.detail === "string" ? sentence(data.detail) : "Sign-in failed");
      form.reset(); form.password.type = "password"; $("#signup-done").classList.add("hidden");
      temporary = data.password_change_required ? body.password : null;
      await boot();
    } catch (e) { $("#login-error").textContent = e.message; } finally { button.disabled = false; }
  });

  // ---- replacing a temporary password
  const newRules = () => { const f = $("#newpw-form"); return passwordHints($("#newpw-rules"), f.password.value, f.repeat.value, me && me.user); };
  $("#newpw-form").addEventListener("input", newRules);
  function startNewPassword() {
    gate("newpw");
    $("#newpw-current").classList.toggle("hidden", temporary !== null);
    $("#newpw-error").textContent = ""; newRules();
    $("#newpw-form")[temporary === null ? "current" : "password"].focus();
  }
  $("#newpw-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const f = ev.target, error = $("#newpw-error"), button = f.querySelector("button");
    error.textContent = "";
    if (!newRules()) { error.textContent = "The password does not meet the rules above."; return; }
    button.disabled = true;
    try {
      await post("/auth/password", { current: temporary === null ? f.current.value : temporary, new: f.password.value });
      temporary = null; f.reset();
      await boot();
    } catch (e) { error.textContent = e.message; } finally { button.disabled = false; }
  });

  // ---- two-factor sign-in: required by the role, or switched on under My account
  async function startMfa(optional) {
    gate("mfa");
    $("#mfa-why").textContent = optional ? "From now on you will enter a one-time code at every sign-in." : "Your role requires a one-time code at every sign-in.";
    $("#mfa-later").classList.toggle("hidden", !optional);
    try {
      const d = await api("/auth/mfa/setup", { method: "POST" });
      $("#mfa-secret").textContent = d.secret.match(/.{1,4}/g).join(" ");
      $("#mfa-qr").src = d.qr; $("#mfa-link").href = d.otpauth_uri;
      $("#mfa-code").focus();
    } catch (e) { $("#mfa-error").textContent = e.message; }
  }

  function forgetMfaKey() {                    // the key has done its job: don't leave it in the page
    $("#mfa").classList.add("hidden"); $("#mfa-form").reset(); $("#mfa-error").textContent = "";
    $("#mfa-secret").textContent = ""; $("#mfa-qr").removeAttribute("src"); $("#mfa-link").removeAttribute("href");
  }

  $("#mfa-form").addEventListener("submit", async (ev) => {
    ev.preventDefault(); $("#mfa-error").textContent = "";
    try {
      await post("/auth/mfa/verify", { code: new FormData(ev.target).get("code") });
      forgetMfaKey(); await boot(); toast("Two-factor sign-in is on");
    } catch (e) {
      $("#mfa-error").textContent = /invalid code/i.test(e.message)
        ? "That code is not right. Enter the newest one, and check that your phone sets its clock automatically." : e.message;
    }
  });
  $("#mfa-later").addEventListener("click", () => boot());

  async function signOut() { try { await api("/auth/logout", { method: "POST" }); } catch (e) { /* ignore */ } history.replaceState(null, "", "/"); showLogin(); }
  $("#logout").addEventListener("click", signOut); $("#gate-out").addEventListener("click", signOut);

  async function boot() {
    try { me = await api("/auth/me"); } catch (e) { return showLogin(); }
    options.password_min_length = me.password_min_length || options.password_min_length;
    if (me.password_change_required) return startNewPassword();
    if (me.mfa_pending) return startMfa();
    $("#gate").classList.add("hidden"); $("#login").classList.add("hidden"); forgetMfaKey();
    for (const x of ["#topbar", "#sidebar", "#view"]) $(x).classList.remove("hidden");
    document.body.classList.add("app");
    $("#whoami").textContent = me.user; $("#avatar").textContent = me.user.slice(0, 2).toUpperCase();
    $("#whatami").textContent = (me.role_labels || []).join(", ") + (me.mode === "multi" ? " \u00b7 " + me.tenant : "");
    document.querySelectorAll("#nav a[data-perm]").forEach((a) => a.classList.toggle("hidden", !can(a.dataset.perm)));
    document.querySelectorAll(".navgroup").forEach((g) => g.classList.toggle("hidden", !g.querySelector("a:not(.hidden)")));
    route();
  }
  const can = (perm) => !!(me && (me.permissions || []).includes(perm));
  const when = (perm, make) => (can(perm) ? make() : null);      // leaves out controls the API would refuse anyway
  const SEVERITIES = ["low", "medium", "high", "critical"];
  // roles may close, and call harmless, only up to a severity
  const mayClear = (severity) => SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(((me && me.rules) || {}).max_severity || "low");

  // -------------------------------------------------------------- top bar
  function menu(open) {
    document.body.classList.toggle("menu-open", open); $("#shade").classList.toggle("hidden", !open);
    $("#menu").setAttribute("aria-expanded", String(open));
  }
  $("#menu").addEventListener("click", () => menu(!document.body.classList.contains("menu-open")));
  $("#shade").addEventListener("click", () => menu(false));
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") { menu(false); $("#usermenu").open = false; } });
  document.addEventListener("click", (ev) => { if (!ev.target.closest("#usermenu") || ev.target.closest(".menu-body")) $("#usermenu").open = false; });
  const THEMES = { auto: ["auto", "Theme: same as the system"], light: ["sun", "Theme: light"], dark: ["moon", "Theme: dark"] };
  function themeButton() {
    const [name, label] = THEMES[window.ALATheme.get()] || THEMES.auto, b = $("#theme");
    b.replaceChildren(icon(name)); b.title = label; b.setAttribute("aria-label", label + ". Change");
  }
  $("#theme").addEventListener("click", () => {
    const order = Object.keys(THEMES);
    window.ALATheme.set(order[(order.indexOf(window.ALATheme.get()) + 1) % 3]); themeButton();
  });
  themeButton();

  // --------------------------------------------------------------- router
  const TITLES = { overview: "Overview", orchestrator: "Orchestrator", incidents: "Incidents", incident: "Incident", detections: "Detections", graph: "Environment graph",
    suppressions: "Suppressions", patterns: "Attack patterns", rules: "Detection rules", attack: "ATT&CK coverage", llm: "AI models", integrations: "Integrations", siem: "SIEM dashboards", health: "Log sources",
    compliance: "Compliance", changes: "Change history", users: "Users", roles: "Roles", tokens: "API tokens", notifications: "Notifications", account: "My account" };
  const routes = { incidents: incidentsView, incident: incidentView, detections: detectionsView, graph: graphView,
    compliance: complianceView, health: healthView, llm: llmView };
  const leaving = [];      // cleanup callbacks (e.g. close the live event stream) run when the view changes
  function leave() { while (leaving.length) { try { leaving.pop()(); } catch (e) { /* ignore */ } } }
  let last = null;
  function route() {
    if (!me || $("#view").classList.contains("hidden")) return;
    let [, name, id] = (location.hash || "").split("/");
    if (name === "admin") name = "users";
    const allowed = [...document.querySelectorAll("#nav a:not(.hidden)")].map((a) => a.dataset.view);
    if (!routes[name]) name = allowed[0] || "account";
    const link = $(`#nav a[data-view="${name === "incident" ? "incidents" : name}"]`), closed = link && link.classList.contains("hidden");
    document.querySelectorAll("#nav a").forEach((a) => {
      const on = a.dataset.view === name || (name === "incident" && a.dataset.view === "incidents");
      a.classList.toggle("active", on);
      if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    $("#title").textContent = TITLES[name] || "AI Log Analyzer"; document.title = `${TITLES[name] || "Console"} - AI Log Analyzer`;
    menu(false); leave(); clear();
    const page = h("div"), wait = h("p.loading", "Loading...");      // a slow page that was left draws into its own box
    view.append(page, wait);
    if (last !== null && last !== location.hash) { window.scrollTo(0, 0); view.focus({ preventScroll: true }); }
    last = location.hash;
    let param = ""; try { param = decodeURIComponent(id || ""); } catch (e) { /* a broken link: open the page without it */ }
    if (closed) { page.append(empty("Your role does not include this page", "An administrator can give you another role.")); wait.remove(); return; }
    routes[name](param, page).catch((e) => page.replaceChildren(broken(e))).finally(() => wait.remove());
  }
  window.addEventListener("hashchange", route);

  // ------------------------------------------------------------ incidents
  const VERDICTS = { true_positive: "Real attack", false_positive: "False alarm", benign_true_positive: "Harmless activity" };
  const HARMLESS = ["false_positive", "benign_true_positive"];
  const verdictPill = (v) => (v ? h("span.pill" + (v === "true_positive" ? ".bad" : ".ok"), VERDICTS[v] || v) : null);

  async function incidentsView(severity, view) {
    const q = h("input", { type: "search", placeholder: "Search title, entity or technique", "aria-label": "Search incidents" });
    const status = h("select.inline", { "aria-label": "Status" }, h("option", { value: "open" }, "Open"), h("option", { value: "closed" }, "Closed"),
      h("option", { value: "" }, "Open and closed"));
    const level = h("select.inline", { "aria-label": "Severity" }, h("option", { value: "" }, "Any severity"), SEVERITIES.slice().reverse().map((s) => h("option", { value: s }, sentence(s))));
    level.value = SEVERITIES.includes(severity) ? severity : "";
    const list = h("div");
    async function load() {
      const rows = await api(`/incidents?status=${encodeURIComponent(status.value)}&q=${encodeURIComponent(q.value)}` + (level.value ? "&severity=" + level.value : ""));
      list.replaceChildren(table(["Score", "Severity", "Incident", "Tactics", "Assigned to", "Last seen"], rows.map((r) =>
        h("tr.click", { on: { click: (ev) => { if (!ev.target.closest("a")) location.hash = "#/incident/" + encodeURIComponent(r.id); } } },
          h("td", h("span.score", String(r.score))), h("td", sev(r.severity)),
          h("td.main", h("a", { href: "#/incident/" + encodeURIComponent(r.id) }, h("strong", r.title)), " ", r.breach ? h("span.pill.bad", "breach") : null, r.status !== "open" ? h("span.pill", r.status) : null,
            h("div.muted.small", `${r.detections} detection${r.detections === 1 ? "" : "s"}. ${r.summary || ""}`)),
          h("td.wide-only", (r.tactics || []).map((t) => h("span.chip", t))),
          h("td", { "data-label": "Assigned to" }, r.assignee || h("span.muted", "nobody")), h("td.small.nowrap", { title: fmt(r.last_seen) }, ago(r.last_seen)))),
      "No incidents match", status.value === "open" ? "Nothing open here. New incidents appear as soon as ALA finds them." : "Try another filter.", true));
    }
    const reload = act(load);
    q.addEventListener("change", reload); status.addEventListener("change", reload); level.addEventListener("change", reload);
    view.append(h("div.card", h("div.row", q, status, level), h("p.muted.small", "Highest score first: strongest detection, plus attack stages in order, plus how critical the systems are."), list));
    await load();
  }

  function shapBlock(shap) {
    if (!shap || !shap.top_features) return null;
    const max = Math.max(...shap.top_features.map((f) => Math.abs(f.shap)), 1e-9);
    return h("div", h("div.muted.small", `Model reasons (${shap.model_kind}, SHAP in ${shap.space} units, base ${shap.base_value})`),
      shap.top_features.map((f) => {
        const bar = h("span.bar." + (f.effect === "raises" ? "up" : "down"));
        bar.style.width = Math.max(4, Math.round(160 * Math.abs(f.shap) / max)) + "px";
        return h("div.feature", h("span", f.display_name), h("span.small", f.value_text), h("span", bar, " ", h("span.small.muted", `${f.effect} ${f.shap > 0 ? "+" : ""}${f.shap}`)));
      }));
  }

  function verdictButtons(severity, current, send) {
    return Object.entries(VERDICTS).map(([v, label]) => {
      const blocked = HARMLESS.includes(v) && !mayClear(severity);
      return h("button.ghost.small", { type: "button", disabled: blocked || current === v, title: blocked ? `Your role clears up to ${me.rules.max_severity} severity` : null, on: { click: act(() => send(v)) } }, label);
    });
  }

  // One condition of a rule in words. Of a long list only what was found: the whole rule is on the Detection rules page.
  const OPS = { startswith: "starts with", endswith: "ends with", cidr: "is in", gt: ">", gte: ">=", lt: "<", lte: "<=" };
  function conditionText(c) {
    if (c.text) return c.text;                  // ALA's own behaviour rules: the server has the words for what they measure
    const one = (x) => typeof x === "string" ? `"${x}"` : JSON.stringify(x);      // not JSON: C:\Windows must stay as it was in the log
    const show = (v) => Array.isArray(v) ? v.slice(0, 6).map(one).join(", ") + (v.length > 6 ? ` and ${v.length - 6} more` : "") : one(v);
    const name = c.label || c.field;
    const want = show(c.found && c.found.length ? c.found : c.expected), saw = c.actual === null || c.actual === undefined ? "" : show(c.actual);
    if (c.field === "keywords") return `the line contains ${want}`;
    if (saw && (c.op === "equals" || c.op.split("|").includes("re") || saw === want)) return `${name} is ${saw}`;
    if (c.expected === null || c.expected === undefined) return `${name} ${c.op} ${saw}`.trim();
    return `${name} ${OPS[c.op] || c.op.replaceAll("|", " ")} ${want}${saw ? ` (saw ${saw})` : ""}`;
  }
  // a correlation counts: say how much the rule asks for, and what was there
  const COUNTED = { event_count: "events", value_count: "different values", temporal: "steps", temporal_ordered: "steps in this order" };
  function reasonText(r) {
    const [count, , time] = (r.conditions || []).filter((c) => c.selection === "correlation"), kind = (r.measured || {}).kind;
    if (!count) return (r.conditions || []).map(conditionText).join("; ");
    const limit = String(kind).startsWith("temporal") ? count.expected : count.op === ">=" ? `${count.expected} or more` : `${count.op} ${count.expected}`;
    const s = time ? parseInt(time.expected, 10) : 0, within = !s ? "" : s % 60 ? ` within ${s} seconds` : ` within ${s / 60} minute${s === 60 ? "" : "s"}`;
    return `the rule asks for ${limit} ${COUNTED[kind] || "matches"}${within}, and ALA counted ${count.actual}`;
  }

  const LANGUAGES = { splunk: "Splunk", elastic_kql: "Elastic (KQL)", esql: "Elastic (ES|QL)", wazuh: "Wazuh", wireshark: "Wireshark", source_event_ids: "IDs of the records" };
  // ready-made searches of an alert or an incident. Somebody who sees stand-ins instead of names gets none
  const searches = (p) => (p && p.siem ? h("details", h("summary.small", "Search in your SIEM or Wireshark"),
    Object.entries({ ...p.siem, wireshark: p.wireshark_filter }).filter(([, q]) => q).map(([k, q]) => h("div.small", (LANGUAGES[k] || k) + ": ", h("code", q)))) : null);

  function detectionBlock(d) {
    const ex = d.explanation || {};
    const ev = h("div");
    const evidence = h("div", (d.evidence || []).slice(0, 5).map((e) => h("div.small",
      h("a", { href: "#", on: { click: async (x) => { x.preventDefault(); try { const raw = await api("/events/" + encodeURIComponent(e.id)); ev.replaceChildren(h("pre", JSON.stringify(raw, null, 2))); } catch (er) { ev.replaceChildren(h("span.error", er.message)); } } } }, e.id || "event"),
      " ", e.action || "", " ", e.host || "", " ", e.user || "", " ", e.src_ip || "", " ", (e.command_line || e.dns || "").slice(0, 160))));
    const verdicts = when("alerts:triage", () => h("div.row", h("span.small.muted", "Verdict:"), verdictButtons(d.severity, d.verdict, async (v) => {
      await post(`/detections/${encodeURIComponent(d.id)}/verdict`, { label: v }); toast(`Marked as ${VERDICTS[v].toLowerCase()}`); route(); })));
    return h("div.det." + d.severity, { id: d.id, tabindex: "-1" },
      h("div.row", sev(d.severity), h("strong", d.title), verdictPill(d.verdict)),
      h("p.muted.small", `score ${d.score}, ${d.entity_type} ${d.entity_value}, ${fmt(d.first_seen)}${d.count > 1 ? `, seen ${d.count} times` : ""}`),
      h("p", ex.summary || ""),
      h("div", (d.techniques || []).map((t) => h("span.chip", t)), (d.labels || []).map((t) => h("span.chip", t))),
      (ex.rule_reasons || []).map((r) => h("div.small", h("strong", r.title), ": ", reasonText(r), r.credit ? h("div.muted", `Community rule by ${r.credit.author} (${r.credit.source}, ${r.credit.license})`) : null)),
      shapBlock(ex.shap),
      searches(d.pivots),
      h("details", h("summary.small", "Evidence events"), evidence, ev), verdicts);
  }

  async function incidentView(id, view) {
    const url = `/incidents/${encodeURIComponent(id)}`;
    const inc = await api(url);
    const left = h("div"), right = h("div");
    const b = inc.score_breakdown || {}, open = inc.status === "open";
    const setStatus = async (body, text) => { await post(url + "/status", body); toast(text); route(); };
    const canClose = mayClear(inc.severity);
    const who = h("select.inline", { "aria-label": "Assign to" });
    const actions = when("incidents:triage", () => h("div",
      h("div.row", open
        ? h("button", { type: "button", disabled: !canClose, on: { click: act(async () => {
          if (await confirmed("Close this incident?", "It leaves the open list. You can reopen it, and the change is recorded with a snapshot.", "Close incident")) await setStatus({ status: "closed" }, "Incident closed");
        }) } }, "Close incident")
        : h("button", { type: "button", on: { click: act(() => setStatus({ status: "open" }, "Incident reopened")) } }, "Reopen"),
        h("span.small.muted", "Verdict:"), verdictButtons(inc.severity, inc.verdict, async (v) => { await post(url + "/verdict", { label: v }); toast(`Marked as ${VERDICTS[v].toLowerCase()}`); route(); })),
      h("div.row", h("span.small.muted", "Assign to:"), who,
        inc.assignee === me.user ? null : h("button.ghost.small", { type: "button", on: { click: act(() => setStatus({ status: inc.status, assignee: me.user }, "Assigned to you")) } }, "Assign to me")),
      canClose || !open ? null : h("p.notice.info.small", `Your role closes incidents up to ${me.rules.max_severity} severity. Assign this one to somebody with a higher role.`)));
    left.append(h("div.card",
      h("div.head", h("div.row.nowrap", h("span.score", String(inc.score)), h("h2", inc.title)), h("div.row", sev(inc.severity), h("span.pill" + (open ? ".accent" : ""), inc.status), verdictPill(inc.verdict))),
      h("p", inc.summary),
      h("div.stages", (inc.stage_order || []).map((s) => h("span.stage" + (s.in_order ? ".inorder" : ""), { title: (s.tactic_id || "") + (s.in_order ? ", in the usual order of an attack" : "") }, `${s.name} (${s.detection_ids.length})`))),
      inc.breach ? h("p.notice.warn", `Breach declared ${fmt(inc.breach.declared_at)}. Next deadline: ${fmt(inc.breach.next_due)}`) : null,
      actions,
      h("details", h("summary.small.muted", "How the score was made"), h("p.small.muted", `Strongest detection ${b.max_detection_score}, attack stages +${b.stage_bonus} (${b.ordered_stages} of ${b.distinct_stages} in the usual order, outlined in red above), critical systems +${b.asset_bonus}. Signature ${inc.signature_valid ? "valid" : "INVALID"}.`)),
      searches(inc.pivots)),
    h("div.card", h("h3", "Detections in time order"), inc.detections.map(detectionBlock)));
    const drawing = h("div", h("p.loading", "Loading..."));
    if (can("graph:read")) right.append(h("div.card", h("h3", "Attack graph"), drawing));
    const more = [when("events:read_raw", () => h("button.ghost", { type: "button", on: { click: act(async () => {
      const w = await api(url + "/wireshark");
      await dialog("Look at this traffic in Wireshark", [h("h4", "Display filter"), h("pre", w.display_filter || "(no network traffic in this incident)"), h("h4", "Colouring rules (View > Coloring Rules > Import)"), h("pre", w.coloring_rules)], { ok: "Close", cancel: null });
    }) } }, "Wireshark filter")),
    when("incidents:breach", () => (inc.breach ? null : h("button.danger", { type: "button", on: { click: act(async () => {
      if (!await confirmed("Declare a breach?", "This starts the legal notification deadlines and e-mails the breach contacts.", "Declare breach", true)) return;
      await post(url + "/breach"); toast("Breach declared"); route();
    }) } }, "Declare breach")))].filter(Boolean);
    if (more.length) right.append(h("div.card", h("h3", "More"), h("div.row", more)));
    const llmBox = h("div.card.advisory", h("h3", "AI summary (advisory)"));
    const llmOut = h("div");
    const ask = h("input", { placeholder: "e.g. what did alice do after the RDP logon?", "aria-label": "Question about this incident" });
    const thinking = (fn) => act(async () => { llmOut.textContent = "Thinking..."; try { await fn(); } catch (e) { llmOut.replaceChildren(h("p.error", e.message)); } });
    if (can("llm:use")) llmBox.append(h("div.row", h("button.ghost", { type: "button", on: { click: thinking(async () => renderLlm(llmOut, await api(url + "/llm/summary", { method: "POST" }))) } }, "Summarise"), ask,
      h("button.ghost", { type: "button", on: { click: thinking(async () => {
        const a = await post(url + "/llm/ask", { question: ask.value });
        llmOut.replaceChildren(...(a.warnings || []).map(warning), h("p", a.answer), basedOn(a.cited_event_ids), h("p.small.muted", `${a.model} (${a.provider}${a.remote ? ", remote, pseudonymised" : ", local"})`));
      }) } }, "Ask")));
    llmBox.append(llmOut);
    if (inc.llm) renderLlm(llmOut, inc.llm);
    if (can("llm:use") || inc.llm) right.append(llmBox);
    view.append(h("p.small", h("a", { href: "#/incidents" }, "\u2190 All incidents")), h("div.grid2", left, right));
    if (actions) api("/assignees").then((list) => {
      who.append(h("option", { value: "" }, inc.assignee ? inc.assignee : "nobody"), ...list.filter((u) => u.username !== inc.assignee).map((u) => h("option", { value: u.username }, `${u.username} (${u.roles.join(", ")})`)));
      who.addEventListener("change", () => { if (who.value) act(() => setStatus({ status: inc.status, assignee: who.value }, `Assigned to ${who.value}`))(); });
    }).catch(() => who.remove());
    if (!can("graph:read")) return;
    try { drawing.replaceChildren(window.ALAGraph.mount(await api(url + "/graph?depth=1"), { height: 380, compact: true })); } catch (e) { drawing.replaceChildren(h("p.error", e.message)); }
  }

  // what a language model names as its evidence: an alert on this page, or an event, whose full log entry opens
  function basedOn(ids) {
    const open = async (id) => {
      const alert = id.startsWith("det-") && document.getElementById(id);
      if (alert) { alert.scrollIntoView({ block: "center" }); alert.focus({ preventScroll: true }); return; }
      await dialog("Log entry", h("pre", JSON.stringify(await api("/events/" + encodeURIComponent(id)), null, 2)), { ok: "Close", cancel: null, big: true });
    };
    const link = (id) => h("a.nowrap", { href: "#", on: { click: (ev) => { ev.preventDefault(); open(id).catch((e) => toast(e.message, true)); } } }, id);
    return h("p.small", h("strong", "Based on: "), (ids || []).length ? ids.map((id, i) => [i ? ", " : "", link(id)]) : "the model named no alert or event.");
  }

  const warning = (w) => h("p.notice.warn.small", sentence(w) + (/[.!?]$/.test(w) ? "" : "."));
  function renderLlm(box, r) {
    // warnings come first: the reader must see them before the verdict that they are about
    box.replaceChildren(...(r.warnings || []).map(warning),
      h("p", r.summary || ""), h("p", h("strong", "Suggested verdict: "), (VERDICTS[r.likely_verdict] || (r.likely_verdict || "").replace(/_/g, " ")), ` (${r.confidence} confidence)`),
      h("div", h("strong", "Key findings"), h("ul", (r.key_findings || []).map((x) => h("li", x)))),
      h("div", h("strong", "Next steps"), h("ul", (r.next_steps || []).map((x) => h("li", x)))),
      basedOn(r.cited_event_ids),
      h("p.small.muted", `${r.model} via ${r.provider}${r.remote ? " (remote; users and IPs pseudonymised)" : " (local)"}, ${r.seconds} s.`));
  }

  // ------------------------------------------------------------ detections
  async function detectionsView(_, view) {
    const q = h("input", { type: "search", placeholder: "Search title, entity, technique or rule", "aria-label": "Search detections" });
    const level = h("select.inline", { "aria-label": "Severity" }, h("option", { value: "" }, "Any severity"), SEVERITIES.slice().reverse().map((s) => h("option", { value: s }, sentence(s))));
    const list = h("div");
    async function load() {
      const rows = await api(`/detections?limit=200&q=${encodeURIComponent(q.value)}` + (level.value ? "&severity=" + level.value : ""));
      list.replaceChildren(table(["Score", "Severity", "Detection", "Entity", "Techniques", "Last seen"], rows.map((d) => {
        const link = d.incident_id && can("incidents:read") ? "#/incident/" + encodeURIComponent(d.incident_id) : null;
        return h("tr" + (link ? ".click" : ""), { on: { click: (ev) => { if (link && !ev.target.closest("a")) location.hash = link; } } },
          h("td", h("span.score", String(d.score))), h("td", sev(d.severity)),
          h("td.main", link ? h("a", { href: link }, h("strong", d.title)) : h("strong", d.title), " ", verdictPill(d.verdict), h("div.small.muted", (d.explanation || {}).summary || "")),
          h("td.small", `${d.entity_type}: ${d.entity_value}`), h("td.wide-only", (d.techniques || []).map((t) => h("span.chip", t))), h("td.small.nowrap", { title: fmt(d.last_seen) }, ago(d.last_seen)));
      }), "No detections match", "Try another filter, or check under Log sources that logs are arriving.", true));
    }
    const reload = act(load);
    q.addEventListener("change", reload); level.addEventListener("change", reload);
    view.append(h("div.card", h("div.row", q, level), h("p.muted.small", "The 200 with the highest scores. Related detections are grouped into incidents."), list));
    await load();
  }

  // ----------------------------------------------------------------- graph
  async function graphView(_, view) {
    const center = h("input", { type: "search", placeholder: "Focus on one entity, e.g. host:srv-db or user:alice", "aria-label": "Focus on one entity" });
    const stats = h("p.small.muted"), box = h("div");
    async function load(focus) {
      if (focus !== undefined) center.value = focus;
      const g = await api("/graph" + (center.value.trim() ? "?center=" + encodeURIComponent(center.value.trim()) : ""));
      stats.textContent = `${plural(g.stats.nodes, "entity", "entities")} and ${plural(g.stats.edges, "relationship")}: ${plural(g.stats.alerted, "entity", "entities")} with alerts, ${g.stats.at_risk} close to them, ${plural(g.stats.novel_edges, "new relationship")}.`;
      box.replaceChildren(g.nodes.length ? window.ALAGraph.mount(g, { level: center.value.trim() ? "systems" : "suspicious", onFocus: act((n) => load(n.key)) }) : empty("Nothing found", center.value ? "Write the kind and the name, such as host:srv-db." : "The graph fills as logs arrive."));
    }
    const again = act(() => load());
    center.addEventListener("change", again);
    view.append(h("div.card", h("div.row", center, h("button.ghost", { type: "button", on: { click: act(() => load("")) } }, "Whole environment")), stats, box));
    await load();
  }

  // ------------------------------------------------------------ compliance
  async function complianceView(_, view) {
    const [fws, reports, breaches] = await Promise.all([api("/compliance/frameworks"), api("/compliance/reports"), api("/compliance/breaches")]);
    const verify = can("audit:read") ? await api("/compliance/audit/verify") : null;
    const fw = h("select.grow", { "aria-label": "Framework" }, fws.map((f) => h("option", { value: f.id }, f.name)));
    const now = new Date(), start = new Date(now.getTime() - 30 * 86400000);
    const s = h("input.inline", { type: "date", "aria-label": "From", value: start.toISOString().slice(0, 10) }), e = h("input.inline", { type: "date", "aria-label": "To", value: now.toISOString().slice(0, 10) });
    const names = Object.fromEntries(fws.map((f) => [f.id, f.name]));
    view.append(h("div.card", h("div.head", h("div", h("h2", "Create a report")), verify ? h("span.pill" + (verify.valid ? ".ok" : ".bad"), verify.valid ? `Audit trail verified: ${verify.entries} entries` : "Audit trail BROKEN: " + verify.reason) : null),
      h("div.row", fw, s, e, h("button", { type: "button", on: { click: act(async () => {
        const r = await post("/compliance/reports", { framework: fw.value, start: s.value + "T00:00:00Z", end: e.value + "T23:59:59Z" });
        toast(`Report ready: ${r.summary.met} met, ${r.summary.partial} partly, ${r.summary.gap} gaps, ${r.summary["manual-review"]} to review by hand`); route();
      }) } }, "Generate report"))),
    h("div.card", h("h3", "Reports"), table(["Framework", "Period", "Created", "SHA-256", "Signed off", ""], reports.map((r) => h("tr", h("td", names[r.framework] || r.framework), h("td.small.nowrap", `${fmt(r.period_start).slice(0, 10)} to ${fmt(r.period_end).slice(0, 10)}`),
      h("td.small", fmt(r.created_at), h("div.muted", "by " + r.created_by)), h("td.small", h("code", r.sha256.slice(0, 16) + "...")), h("td", String((r.attestations || []).length)),
      h("td", h("div.row.nowrap", h("a.button.ghost.small", { href: `/api/v1/compliance/reports/${encodeURIComponent(r.id)}?format=html`, target: "_blank", rel: "noopener" }, "Open"), h("a.button.ghost.small", { href: `/api/v1/compliance/reports/${encodeURIComponent(r.id)}?format=csv` }, "CSV"),
        when("reports:attest", () => h("button.ghost.small", { type: "button", on: { click: act(async () => { const st = await askText("Sign off this report", "Your statement", { ok: "Sign off", min: 5, text: "Your name, the time and this statement are added to the report and the audit trail." }); if (st) { await post(`/compliance/reports/${encodeURIComponent(r.id)}/attest`, { statement: st }); toast("Signed off"); route(); } }) } }, "Sign off")))))),
    "No reports yet", "Choose a framework and a period above.")),
    h("div.card", h("h3", "Breaches and notification deadlines"), breaches.length ? breaches.map((b) => h("div.det.critical", h("p", h("strong", `Breach ${b.id}`), " in ", h("a", { href: "#/incident/" + encodeURIComponent(b.incident_id) }, b.incident_id), " ", h("span.pill", b.status)),
      table(["Law or standard", "What to do", "Who to tell", "Due", ""], b.doc.tasks.map((t) => h("tr", h("td", t.framework_name), h("td", t.action), h("td", t.authority), h("td.small", fmt(t.due_at)), h("td", t.done_at ? h("span.pill.ok", `done ${fmt(t.done_at)}`) : !can("incidents:breach") ? "open" : h("button.ghost.small", { type: "button", on: { click: act(async () => { const ref = await askText("Mark as sent", "Reference: ticket or acknowledgement number", { ok: "Mark as sent", max: 200 }); if (ref) { await post(`/compliance/breaches/${encodeURIComponent(b.id)}/tasks/${encodeURIComponent(t.id)}/done`, { reference: ref }); route(); } }) } }, "Mark as sent"))))))) : empty("No breaches declared", "Declare one from an incident.")));
  }

  // ---------------------------------------------------------------- health
  async function healthView(_, view) {
    const hlt = await api("/health/sources");
    const n = (x) => Number(x || 0).toLocaleString();
    view.append(h("div.card", h("p", `${n(hlt.rules_loaded)} detection rules (ATT&CK ${hlt.attack_release}). Active models: ${hlt.models.join(", ") || "none"}. ${hlt.quarantined_recent ? `${n(hlt.quarantined_recent)} records could not be read and were set aside.` : ""}`),
      hlt.rule_errors.length ? h("pre.error", hlt.rule_errors.join("\n")) : null,
      table(["Source", "Type", "Events", "Unreadable", "Last event", "Last received"], hlt.sources.map((r) => h("tr", h("td", h("b", r.source_id)), h("td", r.source_type), h("td", n(r.events_total)), h("td", r.parse_failures ? h("span.pill.warn", n(r.parse_failures)) : "0"), h("td.small", { title: fmt(r.last_event_at) }, ago(r.last_event_at)), h("td.small", { title: fmt(r.last_received_at) }, ago(r.last_received_at)))),
        "No log sources yet", "Connect one under Integrations, or start an agent with an ingest token.")));
    if (hlt.refused.length) view.append(h("div.card", h("h3", "Refused: not logs"), h("p.small.muted", "ALA only takes log records from other systems. What it refused was not stored."),
      table(["Time", "Source", "Reason"], hlt.refused.map((r) => h("tr", h("td.small", fmt(r.at)), h("td", r.source), h("td", r.reason))))));
  }

  // ------------------------------------------------------------------- llm
  async function llmView(_, view) {
    const s = await api("/llm/status");
    view.append(h("div.card", h("h2", "AI model in use"),
      h("p", `${s.config.provider}, model ${s.config.model || "(chosen automatically)"}. Models outside this network are ${s.config.allow_remote ? "allowed" : "blocked"}${s.config.mask_remote ? "; names and addresses are replaced before anything is sent" : ""}.`),
      h("p", s.advice),
      h("p.small.muted", `This computer: ${s.hardware.cpu}, ${s.hardware.cores} cores, ${s.hardware.ram_total_gb} GB memory, graphics ${s.hardware.gpus.map((g) => g.name + " " + g.vram_total_gb.toFixed(1) + " GB").join(", ") || "none"}`)),
    h("div.card", h("h3", "Installed models"), s.installed.length ? h("ul", s.installed.map((m) => h("li", `${m.name}: ${m.local ? "runs here" : "CLOUD (data leaves this network)"}`))) : h("p.muted", "None found on this computer.")),
    h("div.card", h("h3", "Models that suit this computer"), table(["Model", "Fit", "Memory", "Speed", "Score", "Why", "Install"], s.recommendations.map((r) => h("tr", h("td", h("b", r.name)), h("td", r.fit), h("td.nowrap", r.memory_needed_gb + " GB"), h("td.nowrap", r.est_tokens_per_s + " tok/s"), h("td", String(r.score)), h("td.small", r.reasons.join("; ")), h("td", h("code", "ollama pull " + r.pull)))))));
  }

  // shared with overview.js, console.js and admin.js
  window.ALA = { api, post, csrf, h, svg, icon, sev, fmt, ago, route, can, when, mayClear, table, empty, toast, act, dialog, confirmed, askText, secret, passwordHints, startMfa, sentence, plural, SEVERITIES,
    me: () => me, options: () => options, reboot: boot, addView: (name, fn) => { routes[name] = fn; }, onLeave: (fn) => leaving.push(fn) };
  document.addEventListener("DOMContentLoaded", boot);
})();
