/* Users, roles, API tokens, suppressions and the user's own account. Only administrators can change users and roles;
   everybody else who may open these pages just reads them. The API enforces all of it. */
(function () {
  "use strict";
  const A = window.ALA;
  const { api, post, h, icon, fmt, ago, act, dialog, toast, table } = A;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const path = (...parts) => "/" + parts.map(encodeURIComponent).join("/");

  // what the rules of a role mean, in words
  function ruleText(role) {
    const r = role.rules, has = (p) => role.permissions.includes(p), out = [];
    if (has("incidents:triage") || has("alerts:triage")) out.push(r.max_severity === "critical" ? "Closes incidents of any severity" : `Closes incidents up to ${r.max_severity} severity`);
    if (has("suppressions:write")) out.push(r.max_suppress_days ? `Suppresses alerts for up to ${plural(r.max_suppress_days, "day")}` : "Cannot add suppressions");
    if (r.mask_identities) out.push("Sees made-up names instead of real users and addresses");
    if (r.require_mfa) out.push("Needs two-factor sign-in");
    if (r.idle_minutes) out.push(`Signed out after ${r.idle_minutes} minutes without activity`);
    return out;
  }
  const summary = (role) => h("div", h("p", role.description || "No description."), h("ul", ruleText(role).map((x) => h("li", x))));

  function roleSelect(doc, { value, tokens, label } = {}) {
    const me = A.me(), platform = me.roles.includes("platform_admin");
    const usable = doc.roles.filter((r) => (tokens ? !["admin", "platform_admin"].includes(r.name) : r.people && (r.name !== "platform_admin" || platform)));
    const group = (title, list) => (list.length ? h("optgroup", { label: title }, list.map((r) => h("option", { value: r.name }, r.label))) : null);
    const s = h("select", { name: "role", "aria-label": label || "Role" }, tokens ? group("For machines", usable.filter((r) => !r.people)) : null,
      group("Built-in", usable.filter((r) => r.builtin && r.people)), group("Your own", usable.filter((r) => !r.builtin)));
    if (value) s.value = value;
    return s;
  }
  function roleField(doc, opts) {
    const select = roleSelect(doc, opts), about = h("div.notice.info.small"), full = doc.administrators.names.length >= doc.administrators.max;
    const show = () => {
      const role = doc.roles.find((r) => r.name === select.value);
      about.classList.toggle("hidden", !role);
      if (role) about.replaceChildren(summary(role), role.name === "admin" && full && !(opts && opts.value === "admin") ? h("p", h("b", "Both administrator places are taken"), ` (${doc.administrators.names.join(", ")}). Give one of them another role first.`) : "");
    };
    select.addEventListener("change", show); show();
    return { select, node: h("div", h("label", "Role", select), about) };
  }

  const shownOnce = (title, r) => dialog(title, [h("p", "Give this temporary password to ", h("b", r.username), " in person or over the phone. It is shown only now, and it works until " + fmt(r.valid_until).slice(0, 10) + "."),
    A.secret(r.temporary_password), h("p.small.muted", "At the first sign-in they choose a password of their own, and set up two-factor sign-in if their role needs it.")], { ok: "Done", cancel: null });

  // ---------------------------------------------------------------- users
  A.addView("users", async function (_, view) {
    const canWrite = A.can("users:write");
    const [users, doc, waiting] = await Promise.all([api("/users"), api("/roles"), api("/signups")]);
    const seats = doc.administrators;

    const addUser = act(async () => {
      const username = h("input", { maxlength: 64, autocomplete: "off", autocapitalize: "none", spellcheck: "false" }), email = h("input", { type: "email", maxlength: 320, autocomplete: "off" });
      const role = roleField(doc, { value: "soc_l1" });
      const made = await dialog("Add a user", [h("div.fields", h("label", "Username", username), h("label", "E-mail (optional)", email)), role.node,
        h("p.small.muted", "ALA makes a temporary password and shows it to you once.")],
      { ok: "Create user", submit: () => post("/users", { username: username.value.trim(), email: email.value.trim() || null, roles: [role.select.value] }) });
      if (made) { await shownOnce("User created", made); A.route(); }
    });
    const changeRole = (u) => act(async () => {
      const role = roleField(doc, { value: u.roles[0] });
      const done = await dialog("Change the role of " + u.username, [role.node, u.roles.length > 1 ? h("p.small.muted", `Replaces all ${u.roles.length} roles this person has now: ${u.role_labels.join(", ")}.`) : null, h("p.small.muted", "It counts from their next click; they stay signed in.")],
        { ok: "Change role", submit: () => post(path("users", u.id), { roles: [role.select.value] }, "PATCH") });
      if (done) { toast(`${u.username} has a new role`); if (u.you) return A.reboot(); A.route(); }
    });
    const reset = (u) => act(async () => {
      const pw = h("input", { type: "checkbox" }), tf = h("input", { type: "checkbox" });
      pw.checked = true; tf.disabled = !u.mfa_enabled;
      const r = await dialog("Help " + u.username + " sign in again", [h("p", "They are signed out everywhere. Make sure you are really talking to them."),
        h("label.check", pw, "New temporary password"), h("label.check", tf, u.mfa_enabled ? "Remove two-factor sign-in (lost or new phone)" : "Two-factor sign-in is not set up")],
      { ok: "Reset", submit: () => post(path("users", u.id, "reset"), { password: pw.checked, two_factor: tf.checked }) });
      if (r) { if (r.temporary_password) await shownOnce("Password reset", r); else toast("Two-factor sign-in was removed"); A.route(); }
    });
    const toggle = (u) => act(async () => {
      if (!u.disabled && !await A.confirmed(`Disable ${u.username}?`, "They are signed out now and cannot sign in. Their history stays, and you can enable the account again.", "Disable", true)) return;
      await post(path("users", u.id), { disabled: !u.disabled }, "PATCH"); toast(`${u.username} is ${u.disabled ? "enabled" : "disabled"}`); A.route();
    });
    const state = (u) => (u.disabled ? h("span.pill", "disabled") : u.locked ? h("span.pill.warn", "locked for a while") : u.temp_password_until ? h("span.pill.warn", { title: "until " + fmt(u.temp_password_until) }, "temporary password") : h("span.pill.ok", "active"));

    view.append(h("div.card", h("div.head", h("div", h("h2", plural(users.length, "user")), h("p.small.muted", canWrite ? "Only administrators can create users and roles." : "You can look, but only administrators can change users.")),
      h("span.seats", { title: seats.names.join(", ") }, Array.from({ length: seats.max }, (x, i) => h("i.seat" + (i < seats.names.length ? ".taken" : ""))), `${seats.names.length} of ${seats.max} administrators`),
      canWrite ? h("button", { type: "button", id: "add-user", on: { click: addUser } }, icon("plus"), "Add user") : null),
    seats.names.length > seats.max ? h("p.notice.warn", `There are ${seats.names.length} administrators from before the limit of ${seats.max}. Give some of them another role.`) : null,
    table(["User", "Role", "Status", "Two-factor", "Last sign-in", canWrite ? "" : null].filter((x) => x !== null), users.map((u) => h("tr",
      h("td.main", h("div.person", h("span.avatar", { "aria-hidden": "true" }, u.username.slice(0, 2).toUpperCase()), h("div", h("b", u.username, u.you ? h("span.muted.small", " (you)") : null), h("small", u.email || "")))),
      h("td", (u.role_labels.length ? u.role_labels : ["No role"]).map((x) => h("span.pill" + (u.roles.includes("admin") || u.roles.includes("platform_admin") ? ".accent" : ""), x))), h("td", state(u)),
      h("td", { "data-label": "Two-factor" }, u.mfa_enabled ? h("span.pill.ok", "on") : h("span.pill", "off")), h("td.small", { "data-label": "Last sign-in", title: fmt(u.last_login) }, ago(u.last_login)),
      canWrite ? h("td.main", h("div.row.nowrap", h("button.ghost.small", { type: "button", on: { click: changeRole(u) } }, "Change role"),
        u.you ? null : h("button.ghost.small", { type: "button", on: { click: reset(u) } }, "Reset"),
        u.you ? null : h("button.ghost.small", { type: "button", on: { click: toggle(u) } }, u.disabled ? "Enable" : "Disable"))) : null)), "No users", null, true)));

    if (waiting.length) view.prepend(h("div.card", h("h2", `People asking for an account (${waiting.length})`),
      h("p.small.muted", "Check with the person before you approve: ALA has not verified the e-mail address. They get exactly the role you choose."),
      table(["Username", "E-mail", "Requested", ""], waiting.map((u) => {
        const role = roleSelect(doc, { value: "read_only", label: "Role for " + u.username });
        return h("tr", h("td", h("b", u.username)), h("td", u.email || ""), h("td.small", ago(u.created_at)), h("td", canWrite ? h("div.row.nowrap", role,
          h("button.small", { type: "button", on: { click: act(async () => { await post(path("signups", u.id, "approve"), { roles: [role.value] }); toast(`${u.username} can sign in now`); A.route(); }) } }, "Approve"),
          h("button.ghost.small", { type: "button", on: { click: act(async () => { await api(path("signups", u.id), { method: "DELETE" }); toast("Request deleted"); A.route(); }) } }, "Reject")) : null));
      }))));
  });

  // ---------------------------------------------------------------- roles
  function roleEditor(doc, start, existing) {
    const label = h("input", { maxlength: 60, value: existing ? existing.label : "" }), about = h("textarea", { rows: 2, maxlength: 300 });
    about.value = existing ? existing.description : "";
    const from = h("select", h("option", { value: "" }, "Nothing"), doc.roles.filter((r) => r.name !== "platform_admin" && (!existing || r.name !== existing.name)).map((r) => h("option", { value: r.name }, r.label)));
    const boxes = {}, items = {}, groups = {};
    for (const p of doc.privileges) {
      if (p.admin_only) continue;
      boxes[p.name] = h("input", { type: "checkbox", name: p.name });
      items[p.name] = h("label.check", boxes[p.name], h("span", p.label));
      (groups[p.group] = groups[p.group] || []).push(items[p.name]);
    }
    const top = h("select", doc.severities.map((s) => h("option", { value: s }, A.sentence(s))));
    const days = h("input", { type: "number", min: 0, max: 365 }), idle = h("input", { type: "number", min: 5, max: doc.idle_minutes_max, placeholder: `${doc.idle_minutes_max} (server setting)` });
    const hide = h("input", { type: "checkbox" }), mfa = h("input", { type: "checkbox" });
    const triageField = h("label", "May close and clear incidents up to", top), daysField = h("label", "May suppress alerts for at most (days)", days);
    const info = Object.fromEntries(doc.privileges.map((p) => [p.name, p]));
    function sync() {
      for (const n in boxes) {                                  // names stay hidden only without the views that show them
        const no = hide.checked && !info[n].with_hidden_names;
        if (no) boxes[n].checked = false;
        boxes[n].disabled = no; items[n].classList.toggle("off", no);
      }
      const needed = new Set(Object.keys(boxes).filter((n) => boxes[n].checked && info[n].implies).map((n) => info[n].implies));
      for (const n of needed) { boxes[n].checked = true; boxes[n].disabled = true; items[n].title = "Needed by another privilege you chose"; }
      for (const n in boxes) if (!needed.has(n)) items[n].removeAttribute("title");
      triageField.classList.toggle("hidden", !boxes["incidents:triage"].checked && !boxes["alerts:triage"].checked);
      daysField.classList.toggle("hidden", !boxes["suppressions:write"].checked);
    }
    function fill(role) {
      for (const n in boxes) boxes[n].checked = !!role && role.permissions.includes(n);
      const r = role ? role.rules : { max_severity: "medium", max_suppress_days: 7, idle_minutes: null };
      top.value = r.max_severity; days.value = r.max_suppress_days; idle.value = r.idle_minutes || ""; hide.checked = !!r.mask_identities; mfa.checked = !!r.require_mfa;
      sync();
    }
    from.addEventListener("change", () => fill(doc.roles.find((r) => r.name === from.value)));
    for (const b of [...Object.values(boxes), hide]) b.addEventListener("change", sync);
    from.value = start ? start.name : ""; fill(existing || start);
    const body = () => ({ label: label.value.trim(), description: about.value.trim(), permissions: Object.keys(boxes).filter((n) => boxes[n].checked),
      rules: { max_severity: top.value, max_suppress_days: daysField.classList.contains("hidden") ? 0 : parseInt(days.value, 10) || 0, mask_identities: hide.checked, require_mfa: mfa.checked, idle_minutes: idle.value ? parseInt(idle.value, 10) : null } });
    return dialog(existing ? "Change the role " + existing.label : "New role", [h("div.fields", h("label", "Name", label), h("label", "Start from", from)), h("label", "What is it for?", about),
      h("h3", "Privileges"), Object.entries(groups).map(([g, list]) => h("fieldset", h("legend", g), h("div.privs", list))),
      h("p.small.muted", "Creating users, roles and organisations is reserved for administrators and cannot be part of a role you make."),
      h("h3", "Rules"), h("div.fields", triageField, daysField, h("label", "Sign out after minutes without activity", idle)),
      h("label.check", hide, h("span", "Hide real names: show made-up ones instead of users and addresses")), h("label.check", mfa, h("span", "Two-factor sign-in is required")),
      existing && existing.in_use ? h("p.notice.info.small", `${plural(existing.in_use, "account")} with this role: the change counts from their next click.`) : null],
    { ok: existing ? "Save role" : "Create role", big: true, submit: () => {
      const b = body();
      if (b.label.length < 2) throw new Error("Give the role a name.");
      if (!b.permissions.length) throw new Error("Choose at least one privilege.");
      return post(existing ? path("roles", existing.name) : "/roles", b, existing ? "PUT" : "POST");
    } });
  }

  A.addView("roles", async function (_, view) {
    const doc = await api("/roles"), canWrite = A.can("roles:write");
    const make = (start, existing) => act(async () => { const r = await roleEditor(doc, start, existing); if (r) { toast(existing ? `${r.label} was saved` : `${r.label} is ready to use`); A.route(); } });
    const card = (r) => h("div.rolecard", { "data-role": r.name }, h("div.row", h("h3", r.label), r.builtin ? null : h("span.pill.accent", "yours"), r.people ? null : h("span.pill", "API tokens only")),
      h("p", r.description || h("span.muted", "No description.")), h("ul.small", ruleText(r).map((x) => h("li", x))), h("div.grow"),
      h("div.row", h("span.small.muted.grow", `${plural(r.permissions.length, "privilege")}, ${r.in_use ? `used by ${plural(r.in_use, "account")}` : "not in use"}`),
        canWrite && r.builtin && r.people && r.name !== "platform_admin" ? h("button.ghost.small", { type: "button", title: "Make your own role that starts from this one", on: { click: make(r) } }, "Copy") : null,
        canWrite && !r.builtin ? h("button.ghost.small", { type: "button", on: { click: make(null, r) } }, "Change") : null,
        canWrite && !r.builtin ? h("button.ghost.small.dangertext", { type: "button", disabled: !!r.in_use, title: r.in_use ? "Give its users another role first" : null, on: { click: act(async () => {
          if (await A.confirmed(`Delete the role ${r.label}?`, "Nobody has it, so nobody loses access.", "Delete", true)) { await api(path("roles", r.name), { method: "DELETE" }); toast("Role deleted"); A.route(); } }) } }, "Delete") : null));
    const own = doc.roles.filter((r) => !r.builtin), builtin = doc.roles.filter((r) => r.builtin);
    view.append(h("div.card", h("div.head", h("div", h("h2", "Your own roles"), h("p.small.muted", "Made from the same privileges and rules as the built-in ones.")),
      canWrite ? h("button", { type: "button", id: "add-role", on: { click: make(null) } }, icon("plus"), "New role") : null),
    own.length ? h("div.rolegrid", own.map(card)) : A.empty("No roles of your own yet", canWrite ? "Start with New role, or copy a built-in one below." : "An administrator can add them.")),
    h("div.card", h("h2", "Built-in roles"), h("p.small.muted", "They are the same in every installation and cannot be changed. Copy one to adapt it."), h("div.rolegrid", builtin.map(card))));
    const people = doc.roles.filter((r) => r.people), rows = [];
    let group = null;
    for (const p of doc.privileges) {
      if (p.name.startsWith("tenants:") && !people.some((r) => r.permissions.includes(p.name))) continue;
      if (p.group !== group) { group = p.group; rows.push(h("tr.group", h("td", group), h("td", { colspan: people.length }))); }
      rows.push(h("tr", h("td", p.label, p.admin_only ? h("div.small.muted", "administrators only") : null), people.map((r) => { const y = r.permissions.includes(p.name); return h("td" + (y ? ".y" : ".n"), { title: `${r.label}: ${y ? "yes" : "no"}` }, y ? "\u2713" : "\u2013", h("span.sr", y ? "yes" : "no")); })));
    }
    view.append(h("div.card", h("h2", "Compare"), h("div.scroll", h("table.matrix-table", h("thead", h("tr", h("th", "Privilege"), people.map((r) => h("th.v", r.label)))), h("tbody", rows)))));
  });

  // --------------------------------------------------------------- tokens
  A.addView("tokens", async function (_, view) {
    const [toks, doc] = await Promise.all([api("/tokens"), api("/roles")]);
    const labels = Object.fromEntries(doc.roles.map((r) => [r.name, r.label]));
    const create = act(async () => {
      const name = h("input", { maxlength: 100, placeholder: "e.g. go-agent-web01" }), days = h("input", { type: "number", value: 90, min: 1, max: 730 }), role = roleSelect(doc, { value: "ingest", tokens: true });
      const about = h("p.small.muted"), show = () => { const r = doc.roles.find((x) => x.name === role.value); about.textContent = r ? r.description : ""; };
      role.addEventListener("change", show); show();
      const t = await dialog("New API token", [h("label", "Name", name), h("div.fields", h("label", "Role", role), h("label", "Valid for (days)", days)), about, h("p.small.muted", "Give a program only what it needs. Tokens can never create users or roles.")],
        { ok: "Create token", submit: () => { if (!name.value.trim()) throw new Error("Give the token a name."); return post("/tokens", { name: name.value.trim(), roles: [role.value], days: parseInt(days.value, 10) || 0 }); } });
      if (t) { await dialog("Copy the token now", [h("p", "It is shown only once. Set it as ", h("code", "ALA_TOKEN"), " for the Go agent or the Rust fast path, or pass it to the Java SDK."), A.secret(t.token), h("p.small.muted", "Valid until " + fmt(t.expires_at).slice(0, 10) + ".")], { ok: "Done", cancel: null }); A.route(); }
    });
    const now = new Date().toISOString();
    view.append(h("div.card", h("div.head", h("div", h("h2", "API tokens"), h("p.small.muted", "For agents, collectors, monitoring tools and scripts.")), h("button", { type: "button", id: "add-token", on: { click: create } }, icon("plus"), "New token")),
      table(["Name", "Role", "Created by", "Last used", "Valid until", "Status", ""], toks.map((t) => { const over = t.expires_at && t.expires_at < now; return h("tr", h("td", h("b", t.name)), h("td", (t.roles || []).map((r) => h("span.pill", labels[r] || r))), h("td", t.created_by || ""), h("td.small", ago(t.last_used)), h("td.small", fmt(t.expires_at).slice(0, 10)),
        h("td", t.revoked ? h("span.pill", "revoked") : over ? h("span.pill", "expired") : h("span.pill.ok", "active")),
        h("td", t.revoked || over ? null : h("button.ghost.small.dangertext", { type: "button", on: { click: act(async () => { if (await A.confirmed(`Revoke ${t.name}?`, "Programs that use it stop working at once. This cannot be undone.", "Revoke", true)) { await api(path("tokens", t.id), { method: "DELETE" }); toast("Token revoked"); A.route(); } }) } }, "Revoke"))); }), "No tokens yet", "An agent needs one to send logs.")));
  });

  // --------------------------------------------------------- suppressions
  A.addView("suppressions", async function (_, view) {
    const sups = await api("/suppressions"), most = ((A.me().rules || {}).max_suppress_days) || 0, canWrite = A.can("suppressions:write");
    const add = act(async () => {
      const type = h("select", ["host", "user", "ip", "domain", "process"].map((x) => h("option", { value: x }, x))), value = h("input", { maxlength: 255 }), tech = h("input", { maxlength: 32, placeholder: "e.g. T1110" }), rule = h("input", { maxlength: 128 });
      const days = h("input", { type: "number", min: 1, max: most, value: Math.min(7, most) }), reason = h("textarea", { rows: 2, maxlength: 2000 });
      const done = await dialog("Suppress alerts", [h("p", "Matching alerts stay in the records but no longer raise incidents. Fill in one or more: all of them have to match."), h("div.fields", h("label", "Kind of entity", type), h("label", "Its name or address", value), h("label", "ATT&CK technique", tech), h("label", "Rule ID", rule)),
        h("label", "Why?", reason), h("label", `For how many days? (your role: at most ${most})`, days)],
      { ok: "Suppress", submit: () => {
        const v = value.value.trim();
        if (!v && !tech.value.trim() && !rule.value.trim()) throw new Error("Name an entity, a technique or a rule.");
        if (reason.value.trim().length < 3) throw new Error("Say why, for whoever looks at this later.");
        return post("/suppressions", { entity_type: v ? type.value : null, entity_value: v || null, technique: tech.value.trim() || null, rule_id: rule.value.trim() || null, reason: reason.value.trim(), days: parseInt(days.value, 10) || 0 });
      } });
      if (done) { toast("Suppressed"); A.route(); }
    });
    view.append(h("div.card", h("div.head", h("div", h("h2", "Active suppressions"), h("p.small.muted", "Known noise that should not raise incidents, always for a limited time.")), canWrite && most ? h("button", { type: "button", on: { click: add } }, icon("plus"), "Suppress alerts") : null),
      table(["What", "Technique or rule", "Why", "By", "Until", ""], sups.map((s) => h("tr", h("td", s.entity_value ? `${s.entity_type}: ${s.entity_value}` : "anything"), h("td", s.technique || "", " ", s.rule_id || ""), h("td", s.reason), h("td", s.created_by || ""), h("td.small", fmt(s.expires_at).slice(0, 16)),
        h("td", canWrite ? h("button.ghost.small", { type: "button", on: { click: act(async () => { await api(path("suppressions", s.id), { method: "DELETE" }); toast("Removed. You can bring it back from Change history."); A.route(); }) } }, "Remove") : null))), "Nothing is suppressed", "Every alert counts.")));
  });

  // ----------------------------------------------------------- my account
  A.addView("account", async function (_, view) {
    const me = await api("/auth/me"), form = h("form", { novalidate: true });
    const current = h("input", { type: "password", name: "current", autocomplete: "current-password" }), pw = h("input", { type: "password", name: "password", autocomplete: "new-password" }), again = h("input", { type: "password", name: "repeat", autocomplete: "new-password" });
    const hints = h("ul.small.rules"), check = () => A.passwordHints(hints, pw.value, again.value, me.user), said = h("p.error", { role: "alert" });
    form.append(h("input.hidden", { type: "text", name: "username", autocomplete: "username", value: me.user, readonly: true }), h("label", "Current password", current), h("label", "New password", pw), hints, h("label", "Repeat new password", again), h("button", { type: "submit" }, "Change password"), said);
    form.addEventListener("input", check); check();
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault(); said.textContent = "";
      if (!check()) { said.textContent = "The password does not meet the rules above."; return; }
      try { await post("/auth/password", { current: current.value, new: pw.value }); form.reset(); check(); toast("Password changed. Other devices were signed out."); } catch (e) { said.textContent = e.message; }
    });
    const role = { rules: me.rules, permissions: me.permissions };
    const fact = (k, v) => [h("dt", k), h("dd", v)];
    view.append(h("div.grid2.even",
      h("div", h("div.card", h("div.head", h("div.person", h("span.avatar", { "aria-hidden": "true" }, me.user.slice(0, 2).toUpperCase()), h("div", h("b", me.user), h("small", me.email || "no e-mail address")))),
        h("dl.facts", fact("Role", me.role_labels.map((x) => h("span.pill.accent", x))), fact("Organisation", me.tenant), fact("Signed in", fmt(me.last_login)))),
      h("div.card", h("h2", "What your role allows"), h("ul", ruleText(role).map((x) => h("li", x)), h("li", plural(me.permissions.length, "privilege"))), h("p.small.muted", "An administrator can change your role.")),
      h("div.card", h("h2", "Two-factor sign-in"), me.mfa_enabled ? [h("p", h("span.pill.ok", "on"), " You enter a code from your authenticator app at every sign-in."), h("p.small.muted", "New phone? Ask an administrator to reset it, then set it up again.")] :
        [h("p", h("span.pill.warn", "off"), " A stolen password is enough to sign in as you."), h("button", { type: "button", id: "mfa-on", on: { click: () => A.startMfa(true) } }, "Set up with Google Authenticator")])),
      h("div.card", h("h2", "Change password"), form)));
  });
})();
