/* Live alert centre: a bell in the top bar with an unread count, a dropdown of the most recent detections and
   incidents, and a toast for every new high or critical alert. One event stream stays open on every page, so an
   analyst sees activity the moment ALA finds it. Also registers the Notifications page (who is e-mailed, delivery
   log). All text is placed with textContent through ALA.h: log-derived strings never become markup. */
(function () {
  "use strict";
  const A = window.ALA;
  const $ = (s) => document.querySelector(s);
  const h = A.h, fmt = A.fmt, ago = A.ago;

  const MAX = 40;
  const btn = $("#notif-btn"), panel = $("#notif-panel"), listBox = $("#notif-list"), badge = $("#notif-badge"), clearBtn = $("#notif-clear");
  let items = [];        // {kind, id, severity, title, text, at, href, read}
  let unread = 0;
  let stream = null;
  let primed = false;    // once the first load is done, later events are live and raise a toast

  // ------------------------------------------------------------ the bell
  function badgeUpdate() {
    badge.textContent = unread > 99 ? "99+" : String(unread);
    badge.classList.toggle("hidden", unread <= 0);
  }
  function render() {
    if (!items.length) {
      listBox.replaceChildren(h("div.notif-empty", "No alerts yet. New detections appear here the moment ALA finds them."));
      return;
    }
    listBox.replaceChildren(...items.map((it) => h("a", {
      class: "notif-item " + (it.severity || "low") + (it.read ? "" : " unread"), href: it.href,
      on: { click: () => { it.read = true; closePanel(); } },
    }, h("span.dot"), h("div", h("b", it.title), it.text ? h("small", it.text) : null),
      h("time", { datetime: it.at || "", title: fmt(it.at) }, ago(it.at)))));
  }
  function openPanel() { panel.classList.remove("hidden"); btn.setAttribute("aria-expanded", "true"); markAllRead(); }
  function closePanel() { panel.classList.add("hidden"); btn.setAttribute("aria-expanded", "false"); }
  function markAllRead() { unread = 0; items.forEach((it) => { it.read = true; }); badgeUpdate(); render(); }

  btn.addEventListener("click", (ev) => { ev.stopPropagation(); panel.classList.contains("hidden") ? openPanel() : closePanel(); });
  clearBtn.addEventListener("click", markAllRead);
  document.addEventListener("click", (ev) => { if (!ev.target.closest("#notif-panel") && !ev.target.closest("#notif-btn")) closePanel(); });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closePanel(); });

  // ------------------------------------------------------ incoming alerts
  function toItem(kind, d) {
    const severity = d.severity || "low";
    const title = d.title || (kind === "incident" ? "Incident" : "Detection");
    const text = kind === "incident"
      ? (d.summary || (d.techniques || []).join(", "))
      : ((d.explanation && d.explanation.summary) || (d.entity_type ? d.entity_type + ": " + d.entity_value : ""));
    const href = kind === "incident" ? "#/incident/" + encodeURIComponent(d.id)
      : (d.incident_id ? "#/incident/" + encodeURIComponent(d.incident_id) : "#/detections");
    return { kind: kind, id: d.id, severity: severity, title: title, text: String(text || "").slice(0, 140),
      at: d.last_seen || d.created_at || d.first_seen || new Date().toISOString(), href: href, read: false };
  }
  function add(kind, data, silent) {
    const it = toItem(kind, data);
    if (data.news === false) {              // somebody assigned it or gave a verdict: no new attack, so no new alert
      const old = items.findIndex((x) => x.kind === it.kind && x.id === it.id);
      if (old >= 0) { it.read = items[old].read; it.text = items[old].text || it.text; it.at = items[old].at; items[old] = it; render(); }
      return;
    }
    items = items.filter((x) => !(x.kind === it.kind && x.id === it.id));   // the stream re-sends updated rows
    items.unshift(it);
    if (items.length > MAX) items.length = MAX;
    const panelOpen = !panel.classList.contains("hidden");
    if (silent || panelOpen) { it.read = true; } else { unread += 1; }
    if (!silent && primed && (it.severity === "critical" || it.severity === "high")) {
      A.toast((it.severity === "critical" ? "Critical" : "High") + " alert: " + it.title, it.severity === "critical");
    }
    badgeUpdate(); render();
  }

  function startStream() {
    if (stream || !A.can("alerts:read") || !window.EventSource) return;
    primed = false;
    A.api("/detections?limit=12").then((rows) => {
      (rows || []).slice().reverse().forEach((d) => add("detection", d, true));
    }).catch(() => { /* the bell still works for live events */ }).finally(() => { primed = true; });
    const es = new EventSource("/api/v1/stream");
    stream = es;
    es.addEventListener("detection", (e) => { try { add("detection", JSON.parse(e.data)); } catch (x) { /* ignore */ } });
    es.addEventListener("incident", (e) => { try { add("incident", JSON.parse(e.data)); } catch (x) { /* ignore */ } });
  }
  function stopStream() {
    if (stream) { stream.close(); stream = null; }
    items = []; unread = 0; primed = false; closePanel(); badgeUpdate(); render();
  }

  // The bell shows (and the stream runs) only while signed in with permission to see alerts.
  function sync() {
    const on = document.body.classList.contains("app") && A.can("alerts:read");
    btn.classList.toggle("hidden", !on);
    if (on) startStream(); else stopStream();
  }
  new MutationObserver(sync).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  render(); sync();

  // --------------------------------------------------- the settings page
  const STATUS = { sent: "ok", failed: "bad", skipped: "warn", digested: "warn" };
  const splitList = (ta) => ta.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);

  async function notificationsView(_, viewEl) {
    const [settings, log] = await Promise.all([A.api("/settings"), A.api("/notifications")]);
    const nf = settings.notify || {}, email = nf.email || {}, hook = nf.webhook || {};

    const recipients = h("textarea", { rows: "3", spellcheck: "false", placeholder: "One address per line" });
    recipients.value = (email.recipients || []).join("\n");
    const minsev = h("select", A.SEVERITIES.slice().reverse().map((s) => h("option", { value: s }, A.sentence(s) + " and above")));
    minsev.value = email.min_severity || "high";
    const breach = h("textarea", { rows: "2", spellcheck: "false", placeholder: "Who to e-mail when a breach is declared" });
    breach.value = (nf.breach_recipients || []).join("\n");
    const slack = h("input", { type: "text", spellcheck: "false", placeholder: "Slack incoming-webhook URL (optional)" });
    slack.value = nf.slack_webhook || "";
    const teams = h("input", { type: "text", spellcheck: "false", placeholder: "Microsoft Teams webhook URL (optional)" });
    teams.value = nf.teams_webhook || "";
    const hookUrl = h("input", { type: "text", spellcheck: "false", placeholder: "Generic webhook URL (optional)" });
    hookUrl.value = hook.url || "";
    const hookSecret = h("input", { type: "text", spellcheck: "false", placeholder: "Shared secret for the webhook signature (optional)" });
    hookSecret.value = hook.secret || "";

    const save = h("button", { type: "button" }, "Save settings");
    save.addEventListener("click", A.act(async () => {
      const payload = Object.assign({}, nf);
      payload.email = Object.assign({}, email, { recipients: splitList(recipients), min_severity: minsev.value });
      const br = splitList(breach);
      if (br.length) payload.breach_recipients = br; else delete payload.breach_recipients;
      if (slack.value.trim()) payload.slack_webhook = slack.value.trim(); else delete payload.slack_webhook;
      if (teams.value.trim()) payload.teams_webhook = teams.value.trim(); else delete payload.teams_webhook;
      if (hookUrl.value.trim()) payload.webhook = { url: hookUrl.value.trim(), secret: hookSecret.value.trim() || undefined };
      else delete payload.webhook;
      await A.api("/settings", { method: "PATCH", body: JSON.stringify({ notify: payload }) });
      A.toast("Notification settings saved"); A.route();
    }));

    viewEl.append(
      h("div.card",
        h("p.muted.small", "ALA e-mails and messages an alert the moment an incident reaches the severity you choose here, "
          + "with a one-click link back to the incident. Delivery is rate-limited; anything held is sent as a short digest."),
        h("div.grid2.even",
          h("div", h("label", "E-mail recipients", recipients), h("label", "E-mail alerts at severity", minsev)),
          h("div", h("label", "Breach-notice recipients", breach),
            h("fieldset", h("legend", "Chat and webhooks"),
              h("label", "Slack", slack), h("label", "Microsoft Teams", teams),
              h("label", "Webhook URL", hookUrl), h("label", "Webhook secret", hookSecret)))),
        h("div.row", save),
        h("p.notice.info.small", "E-mail is sent through the mail relay in the server configuration (notify.smtp). "
          + "If the log below shows \u201cSMTP not configured\u201d, ask your administrator to set it.")),
      h("div.card", h("h3", "Recent deliveries"),
        A.table(["When", "Channel", "To", "Alert", "Status"], (log || []).map((r) => h("tr",
          h("td.small.nowrap", { title: fmt(r.created_at) }, ago(r.created_at)),
          h("td", r.channel), h("td.small", r.target),
          h("td.main", r.subject, r.error ? h("div.small.error", r.error) : null),
          h("td", h("span", { class: "pill " + (STATUS[r.status] || "") }, r.status)))),
        "No alerts delivered yet", "Deliveries appear here once an incident reaches the severity set above.", true)));
  }

  A.addView("notifications", notificationsView);
})();
