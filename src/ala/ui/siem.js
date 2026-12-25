/* Dashboards and alerts that ALA creates in a connected SIEM: choose, look at the preview, tick the box, create. The
   same content can be downloaded as files. */
(function () {
  "use strict";
  const A = window.ALA;
  const { api, h, act, dialog, toast, table, csrf } = A;
  const num = (n) => Number(n || 0).toLocaleString();
  const plural = (n, one) => `${num(n)} ${one}${n === 1 ? "" : "s"}`;
  const pill = (text, cls) => h("span.pill." + (cls || "neutral"), text);
  const card = (...kids) => h("div.card", ...kids);
  const STATUS = {
    new: ["New", "ok", "will be created"], update: ["Update", "warn", "ALA has a newer version"],
    edited: ["Changed there", "warn", "somebody changed it in the SIEM: ALA's version replaces it, the snapshot keeps theirs"],
    remove: ["Remove", "bad", "ALA made it earlier and it is not in your choice"], same: ["Up to date", "neutral", "nothing to do"],
    foreign: ["Not ALA's", "neutral", "something with this name exists and was not made here, so it is left alone"],
  };
  const GROUPS = { dashboards: "Dashboards", alerts: "Alerts on ALA's findings", rules: "Detection rules", setup: "Needed by the dashboards", old: "From earlier" };
  const FROM = { own: "ALA's own", community: "SigmaHQ community", custom: "Yours" };

  const check = (label, checked, text, value) => {
    const box = h("input", { type: "checkbox", checked, value });
    return { box, row: h("label.check", box, h("span", h("b", label), text ? h("small.muted", text) : null)) };
  };
  const list = (items, title) => (items.length ? [h("div.sect-title", title), h("ul", items.map((x) => h("li", x)))] : null);

  A.addView("siem", async function (_, view) {
    const all = await api("/siem");
    const conn = Object.fromEntries(all.connections.map((c) => [c.id, c]));
    const target = h("select", { "aria-label": "SIEM" }, all.connections.map((c) => h("option", { value: c.id, disabled: !c.enabled }, `${c.name} (${c.label}${c.enabled ? "" : ", off"})`)),
      h("optgroup", { label: "Without a connection: download only" }, all.kinds.map((k) => h("option", { value: "kind:" + k.kind }, `Files for ${k.label}`))));
    const dash = all.dashboards.map((d) => check(d.title, true, `${d.description} ${d.panels} charts and tables.`, d.id));
    const alerts = check("Alerts on ALA's findings", true, all.alerts.map((a) => a.title).join(", ") + ". Checked every 5 minutes.");
    const rules = check("Detection rules", false, "ALA's rules, translated into searches that the SIEM runs on its own logs. Rules that a SIEM cannot express are left out, with the reason.");
    const products = all.products.map((p) => check(p.title, false, "", p.id)), origins = Object.entries(FROM).map(([v, t]) => check(t, true, "", v));
    const level = h("select", { "aria-label": "Lowest level" }, all.levels.slice().reverse().map((l) => h("option", { value: l, selected: l === "high" }, l === "critical" ? "critical only" : `${l} and above`)));
    const limit = h("input", { type: "number", min: 1, max: all.max_rules, value: 50, "aria-label": "At most this many rules" });
    const prune = check("Also remove ALA's older objects that are not ticked here", false);
    prune.row.classList.add("line");
    const more = h("div.subform.hidden", h("fieldset", h("legend", "For logs from"), h("div.checks", products.map((p) => p.row))), h("fieldset", h("legend", "Rules from"), h("div.checks", origins.map((o) => o.row))),
      h("div.row", h("label", "Level", level), h("label", `At most (1 to ${all.max_rules})`, limit)), h("p.small.muted", "Every rule is one more scheduled search. Start with the most severe ones and watch the load."));
    const result = h("div", { "aria-live": "polite" });
    const offline = () => target.value.startsWith("kind:");
    const picked = (boxes) => boxes.filter((b) => b.box.checked).map((b) => b.box.value);

    function choice() {
      const c = { dashboards: picked(dash), alerts: alerts.box.checked, rules: rules.box.checked, products: picked(products), origins: picked(origins), min_level: level.value, limit: Number(limit.value) };
      if (!c.dashboards.length && !c.alerts && !c.rules && !prune.box.checked) throw new Error("Tick at least one thing to create.");
      if (c.rules && !c.products.length) throw new Error("Choose at least one kind of log for the detection rules.");
      if (c.rules && !c.origins.length) throw new Error("Choose where the detection rules come from.");
      if (!(c.limit >= 1 && c.limit <= all.max_rules && Number.isInteger(c.limit))) throw new Error(`The number of rules must be between 1 and ${all.max_rules}.`);
      return c;
    }

    const preview = h("button", { type: "button", on: { click: act(async () => {
      const id = target.value, c = choice(), withPrune = prune.box.checked;
      result.replaceChildren(card(h("p.muted", "Comparing with what is in the SIEM now...")));
      try { showPlan(id, c, withPrune, await api(`/siem/${encodeURIComponent(id)}/plan`, { method: "POST", body: JSON.stringify({ choice: c, prune: withPrune }) })); } catch (e) { result.replaceChildren(card(h("p.error", e.message))); }
    }) } }, "Preview");
    const files = h("button.ghost", { type: "button", on: { click: act(async () => {
      const id = target.value, body = { kind: offline() ? id.slice(5) : conn[id].kind, integration_id: offline() ? null : id, choice: choice() };
      const res = await fetch("/api/v1/siem/package", { method: "POST", headers: { "content-type": "application/json", "x-ala-csrf": csrf() }, body: JSON.stringify(body) });
      if (!res.ok) { const e = await res.json().catch(() => ({})); throw new Error(typeof e.detail === "string" ? e.detail : "The files could not be made."); }
      const url = URL.createObjectURL(await res.blob());
      const a = h("a", { href: url, download: /filename="([\w.-]+)"/.exec(res.headers.get("content-disposition") || "")?.[1] || "ala-siem.zip" });
      document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
      toast("Downloaded. README.txt inside says where each file goes.");
    }) } }, "Download as files");
    const remove = h("button.ghost.dangertext", { type: "button", on: { click: act(takeAway) } }, "Remove everything ALA made here");

    function showPlan(id, c, withPrune, p) {
      const work = ["new", "update", "edited", "remove"].reduce((n, s) => n + p.counts[s], 0);
      const order = Object.keys(STATUS), rows = p.objects.slice().sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
      const ack = h("input", { type: "checkbox" }), restart = h("input", { type: "checkbox" });
      const go = h("button", { type: "button", disabled: true }, `Do this in ${p.integration.name}`), said = h("p.error", { role: "alert" });
      ack.addEventListener("change", () => { go.disabled = !ack.checked; });
      go.addEventListener("click", async () => {
        go.disabled = true; said.textContent = ""; go.textContent = "Working...";
        try {
          const r = await api(`/siem/${encodeURIComponent(id)}/deploy`, { method: "POST", body: JSON.stringify({ choice: c, prune: withPrune, plan_sha: p.plan_sha, restart: restart.checked, acknowledged: ack.checked }) });
          done(r, p.integration.name);
        } catch (e) { said.textContent = e.message; go.textContent = `Do this in ${p.integration.name}`; go.disabled = !ack.checked; }
      });
      result.replaceChildren(card(h("h3", "Preview"),
        h("p", work ? `${plural(work, "object")} will be written or removed in ${p.integration.name}. Nothing has been written yet.` : "Everything you chose is already there and up to date."),
        h("p", order.filter((s) => p.counts[s]).map((s) => [pill(`${STATUS[s][0]} ${num(p.counts[s])}`, STATUS[s][1]), " "])),
        p.notes.length ? h("div.notice.info", p.notes.map((n) => h("p", n))) : null,
        table(["What", "Kind", "State"], rows.map((o) => h("tr", h("td.main", o.title, o.detail ? h("div.small.muted", o.detail) : null), h("td.small", GROUPS[o.group]),
          h("td", pill(STATUS[o.status][0], STATUS[o.status][1]), h("div.small.muted", STATUS[o.status][2])))), "Nothing chosen", "", true),
        p.skipped.length ? h("details", h("summary", `${plural(p.skipped.length, "rule")} left out, and why`), h("ul", p.skipped_reasons.map((r) => h("li", `${num(r.count)}: ${r.reason}`))),
          h("details", h("summary.small", "Which ones"), h("ul.small", p.skipped.map((s) => h("li", s.title))))) : null,
        work ? h("div.reason", h("div.sect-title", "What this does"), h("p", p.reason.effect), h("div.proscons", h("div.pros", list(p.reason.pros, "Pros")), h("div.cons", list(p.reason.cons, "Cons"))),
          p.restart ? h("label.ack", restart, h("span", "Restart the Wazuh manager now, so that the rules take effect. Without this they wait for its next restart.")) : null,
          h("label.ack", ack, h("span", "I have looked at the preview and want these changes. A snapshot is taken first, so they can be rolled back.")), said, h("div.row", go)) : null));
      result.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    function done(r, name) {
      result.replaceChildren(card(h("h3", "Done"), h("p", `${plural(r.written, "object")} written and ${num(r.removed)} removed in ${name}.`), (r.notes || []).map((n) => h("p.notice.info", n)),
        h("p", h("a", { href: "#/changes/" + r.change_id }, "Open the change record"), " to see before and after, or to roll it back.")));
    }

    async function takeAway() {
      const id = target.value, c = conn[id], there = await api(`/siem/${encodeURIComponent(id)}/objects`);
      if (!there.objects.length) { toast(`ALA has nothing in ${c.name} that could be removed`); return; }
      const ack = h("input", { type: "checkbox" }), restart = h("input", { type: "checkbox" });
      const r = await dialog(`Remove ALA's objects from ${c.name}?`, h("div", h("p", `${plural(there.objects.length, "object")} made by ALA will be deleted. Objects made by other people stay.`), there.notes.map((n) => h("p.small.muted", n)),
        h("details", h("summary", "Which ones"), h("ul.small", there.objects.map((o) => h("li", o.split("/").slice(1).join("/"))))),
        there.restart ? h("label.ack", restart, h("span", "Restart the Wazuh manager now, so that the rules stop.")) : null,
        h("label.ack", ack, h("span", "I want to remove them. A snapshot is taken first, so this can be rolled back."))), { ok: "Remove", danger: true, submit: async () => {
        if (!ack.checked) throw new Error("Tick the box to confirm.");
        return api(`/siem/${encodeURIComponent(id)}/remove`, { method: "POST", body: JSON.stringify({ restart: restart.checked, acknowledged: true }) });
      } });
      if (r) done(r, c.name);
    }

    const sync = () => {
      more.classList.toggle("hidden", !rules.box.checked);
      for (const x of [preview, remove, prune.row]) x.classList.toggle("hidden", offline());
      files.classList.toggle("ghost", !offline());
    };
    for (const x of [target, rules.box]) x.addEventListener("change", () => { sync(); result.replaceChildren(); });
    sync();
    view.append(card(h("p", "Puts ALA's findings where your team already works: dashboards, alerts and detection rules inside your SIEM. You see a preview first, and every change can be rolled back."),
      all.connections.length ? null : h("p.notice.info", "No SIEM is connected for this yet. ", A.can("connectors:write") ? h("a", { href: "#/integrations" }, "Connect Splunk, Elastic, OpenSearch or Wazuh") : "An administrator can connect one under Integrations", ", or download the files and install them by hand."),
      h("div", h("label", "Where", target), h("fieldset", h("legend", "Dashboards"), h("div.checks.wide", dash.map((d) => d.row))), h("fieldset", h("legend", "Alerts and rules"), h("div.checks.wide", alerts.row, rules.row), more),
        prune.row, h("div.row", preview, files, remove))), result);
  });
})();
