/* Entity graph in SVG (no third-party code, so it works without internet access). window.ALAGraph.mount(data, options)
   returns the finished panel: what to show, zoom, drawing, legend and the details of the chosen entity. */
(function () {
  "use strict";
  const SHAPE = { user: "circle", cloud_identity: "circle", process: "small", host: "rect", cloud: "rect", web_server: "rect", ip: "diamond", sensor: "diamond", domain: "triangle" };
  const WORDS = { alerted: "has alerts", "at-risk": "close to alerts", new: "seen for the first time", baseline: "normal" };
  const LEVELS = { suspicious: "Suspicious and what it touches", systems: "All systems, without ordinary programs", all: "Everything" };
  const RANK = { alerted: 3, novel: 2, observed: 1, baseline: 0 };
  const cls = (s) => "st-" + String(s).replace(/\W/g, "");
  const nameOf = (n) => (n.type === "process" && n.attrs && n.attrs.name ? n.attrs.name : String(n.value));
  const riskOf = (n) => Math.max(n.risk || 0, n.propagated_risk || 0);
  // web requests are counted from the stored log lines, and identical lines of one second are stored once
  const times = (e) => (e.relation === "web_request" ? `web request, ${e.count}${(e.attrs || {}).or_more ? " or more" : ""} recorded`
    : `${e.relation.replace(/_/g, " ")}, ${e.count} time${e.count === 1 ? "" : "s"}`);

  function pick(data, level) {
    const touched = new Set();
    for (const e of data.edges) if (e.status === "alerted" || e.status === "novel") { touched.add(e.src); touched.add(e.dst); }
    const nodes = data.nodes.filter((n) => level === "all" || n.status !== "baseline" || (level === "systems" ? n.type !== "process" : touched.has(n.key)));
    const keys = new Set(nodes.map((n) => n.key)), pairs = new Map();
    for (const e of data.edges) {                 // one line for each pair, drawn as its most serious relationship
      if (!keys.has(e.src) || !keys.has(e.dst) || e.src === e.dst) continue;
      const id = e.src < e.dst ? e.src + "\n" + e.dst : e.dst + "\n" + e.src, p = pairs.get(id);
      if (!p) pairs.set(id, { src: e.src, dst: e.dst, status: e.status, all: [e] });
      else { p.all.push(e); if (RANK[e.status] > RANK[p.status]) p.status = e.status; }
    }
    return { nodes, edges: [...pairs.values()] };
  }

  /* Spring layout: neighbours pull, everything pushes, and the steps get smaller. The same data gives the same picture. */
  function layout(nodes, edges, ratio) {
    const n = nodes.length, at = new Map(nodes.map((x, i) => [x.key, i])), H = 1000, W = H * ratio;
    const k = 0.75 * Math.sqrt(W * H / Math.max(1, n)), P = nodes.map((x, i) => { const r = Math.sqrt((i + 0.5) / n) * H * 0.45; return [W / 2 + r * ratio * Math.cos(i * 2.39996), H / 2 + r * Math.sin(i * 2.39996)]; });
    const links = edges.map((e) => [at.get(e.src), at.get(e.dst)]), rounds = n > 250 ? 140 : 320;
    for (let it = 0; it < rounds; it++) {
      const D = P.map(() => [0, 0]), heat = H * 0.12 * Math.pow(1 - it / rounds, 1.5) + 1;
      for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
        const dx = P[i][0] - P[j][0] || 0.1, dy = P[i][1] - P[j][1] || 0.1, d2 = dx * dx + dy * dy, f = Math.min(k * k / d2, 50);
        D[i][0] += dx * f; D[i][1] += dy * f; D[j][0] -= dx * f; D[j][1] -= dy * f;
      }
      for (const [a, b] of links) {
        const dx = P[a][0] - P[b][0], dy = P[a][1] - P[b][1], f = Math.sqrt(dx * dx + dy * dy) / k;
        D[a][0] -= dx * f; D[a][1] -= dy * f; D[b][0] += dx * f; D[b][1] += dy * f;
      }
      for (let i = 0; i < n; i++) {
        D[i][0] += (W / 2 - P[i][0]) * 0.35; D[i][1] += (H / 2 - P[i][1]) * 0.35 * ratio;
        const len = Math.hypot(D[i][0], D[i][1]) || 1, step = Math.min(len, heat) / len;
        P[i][0] += D[i][0] * step; P[i][1] += D[i][1] * step;
      }
    }
    return P;
  }

  /* Does the line from p to q pass through the box [left, top, right, bottom]? */
  function cut(p, q, box) {
    let from = 0, to = 1;
    for (const k of [0, 1]) {
      const d = q[k] - p[k];
      if (Math.abs(d) < 1e-9) { if (p[k] < box[k] || p[k] > box[k + 2]) return false; continue; }
      const a = (box[k] - p[k]) / d, b = (box[k + 2] - p[k]) / d;
      from = Math.max(from, Math.min(a, b)); to = Math.min(to, Math.max(a, b));
      if (from > to) return false;
    }
    return true;
  }

  function mount(data, { level = "suspicious", height = 560, onFocus, compact } = {}) {
    const { h, svg, fmt } = window.ALA;
    const drawing = svg("svg", { class: "graph", role: "group", "aria-label": "Graph of users, systems and connections" }), details = h("div.graphinfo", { "aria-live": "polite" });
    drawing.style.height = height + "px";
    const select = h("select.inline", { "aria-label": "What to show" }, Object.entries(LEVELS).map(([v, t]) => h("option", { value: v }, t)));
    const counts = h("span.small.muted");
    let shown, pos, marks, lines, labels, view = { x: 0, y: 0, s: 1 }, chosen = null;

    const size = () => [drawing.clientWidth || 800, drawing.clientHeight || height];
    const narrow = () => size()[0] < 500, r = (n) => (n.type === "process" ? 5 : 7 + Math.min(6, riskOf(n) / 16)) * (narrow() ? 0.65 : 1);
    function mark(n) {
      const s = SHAPE[n.type] || "circle", q = r(n);
      if (s === "rect") return svg("rect", { x: -q, y: -q, width: 2 * q, height: 2 * q, rx: 3 });
      if (s === "diamond") return svg("polygon", { points: `0,${-q - 2} ${q + 2},0 0,${q + 2} ${-q - 2},0` });
      if (s === "triangle") return svg("polygon", { points: `0,${-q - 2} ${q + 2},${q} ${-q - 2},${q}` });
      return svg("circle", { r: q });
    }
    function fit() {
      const [W, H] = size(), small = compact || narrow(), xs = pos.map((p) => p[0]), ys = pos.map((p) => p[1]);
      const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys), left = small ? 40 : 60, right = small ? 60 : 110, edge = 24;
      const s = Math.min((W - left - right) / Math.max(1, x1 - x0), (H - 2 * edge) / Math.max(1, y1 - y0), 1.6);
      view = { s, x: left + (W - left - right - s * (x1 - x0)) / 2 - s * x0, y: (H - s * (y1 - y0)) / 2 - s * y0 };
      place();
    }
    function place() {
      const xy = pos.map((p) => [p[0] * view.s + view.x, p[1] * view.s + view.y]), at = new Map(shown.nodes.map((n, i) => [n.key, i]));
      shown.nodes.forEach((n, i) => marks[i].setAttribute("transform", `translate(${xy[i][0].toFixed(1)},${xy[i][1].toFixed(1)})`));
      shown.edges.forEach((e, i) => { const a = xy[at.get(e.src)], b = xy[at.get(e.dst)]; for (const [k, v] of [["x1", a[0]], ["y1", a[1]], ["x2", b[0]], ["y2", b[1]]]) lines[i].setAttribute(k, v.toFixed(1)); });
      const W = size()[0];
      // names: the most important first, and only where they cover neither another name nor another mark; of the free
      // places the one with the fewest lines through it (counted in small pictures only, it would slow large ones down)
      const ends = shown.edges.length > 80 ? [] : shown.edges.map((e) => [xy[at.get(e.src)], xy[at.get(e.dst)]]);
      const boxes = xy.map((p, i) => [p[0] - r(shown.nodes[i]), p[1] - r(shown.nodes[i]), p[0] + r(shown.nodes[i]), p[1] + r(shown.nodes[i]), i]);
      const order = shown.nodes.map((n, i) => i).sort((a, b) => (shown.nodes[b].key === chosen) - (shown.nodes[a].key === chosen) || riskOf(shown.nodes[b]) - riskOf(shown.nodes[a]) || (shown.nodes[a].type === "process") - (shown.nodes[b].type === "process"));
      for (const i of order) {
        const n = shown.nodes[i], w = Math.min(24, nameOf(n).length) * 6.4 + 2, q = r(n) + 3, [x, y] = xy[i];
        const spots = [["start", q, 4, [x + q, y - 7, x + q + w, y + 7]], ["end", -q, 4, [x - q - w, y - 7, x - q, y + 7]],     // right, left, below, above
          ["middle", 0, q + 9, [x - w / 2, y + q - 2, x + w / 2, y + q + 12]], ["middle", 0, -q - 1, [x - w / 2, y - q - 12, x + w / 2, y - q + 2]]];
        const inside = (b) => (b[0] >= 2 && b[2] <= W - 2) || x < 0 || x > W, lined = (s) => ends.filter(([a, b]) => cut(a, b, s[3])).length;
        const free = spots.filter(([, , , b]) => inside(b) && !boxes.some((o) => o[4] !== i && b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1])).sort((a, b) => lined(a) - lined(b))[0], [anchor, dx, dy, box] = free || spots[0];
        labels[i].setAttribute("text-anchor", anchor); labels[i].setAttribute("x", dx); labels[i].setAttribute("y", dy);
        labels[i].classList.toggle("hidden", !free && n.key !== chosen);
        if (free) boxes.push([...box, i]);
      }
    }
    function zoom(f, cx, cy) {
      const [W, H] = size(), x = cx === undefined ? W / 2 : cx, y = cy === undefined ? H / 2 : cy, s = Math.max(0.1, Math.min(8, view.s * f));
      view = { s, x: x - (x - view.x) * s / view.s, y: y - (y - view.y) * s / view.s }; place();
    }

    // the browser writes "null" for an empty child, so leave those out
    const fill = (...kids) => details.replaceChildren(...kids.filter((k) => k !== null));
    const fact = (k, v) => (v === undefined || v === null || v === "" ? [] : [h("dt", k), h("dd", v)]);
    function describe(n) {
      const links = shown.edges.filter((e) => e.src === n.key || e.dst === n.key).sort((a, b) => RANK[b.status] - RANK[a.status]);
      const hidden = data.edges.filter((e) => e.src === n.key || e.dst === n.key).length - links.reduce((s, e) => s + e.all.length, 0), by = new Map(data.nodes.map((x) => [x.key, x]));
      const other = (e) => by.get(e.src === n.key ? e.dst : e.src), a = n.attrs || {};
      fill(h("div.row", h("b", nameOf(n)), h("span.pill", n.type.replace(/_/g, " ")), h("span.pill" + ({ alerted: ".bad", "at-risk": ".warn", new: ".accent" }[n.status] || ""), WORDS[n.status] || n.status),
        onFocus ? h("button.ghost.small", { type: "button", on: { click: () => onFocus(n) } }, "Show only its surroundings") : null),
      h("dl.facts.small", fact("Risk", `${Math.round(riskOf(n))} of 100`), fact("First seen", fmt(n.first_seen)), fact("Last seen", fmt(n.last_seen)), fact("Seen", n.count ? `${n.count} time${n.count === 1 ? "" : "s"}` : ""),
        Object.entries(a).filter(([, v]) => v !== null && v !== "" && typeof v !== "object").map(([k, v]) => fact(window.ALA.sentence(k.replace(/_/g, " ")), String(v)))),
      links.length ? h("ul.small.links", links.slice(0, 12).map((e) => h("li", h("button.linkish", { type: "button", on: { click: () => choose(other(e)) } }, nameOf(other(e))), " ",
        e.all.length === 1 ? times(e.all[0]) : [...new Set(e.all.map((x) => x.relation.replace(/_/g, " ")))].join(", "), e.status === "novel" ? h("span.pill.accent", "never seen before") : e.status === "alerted" ? h("span.pill.bad", "in an alert") : null)), links.length > 12 ? h("li.muted", `and ${links.length - 12} more`) : null) : null,
      hidden > 0 ? h("p.small.muted", `${hidden} ordinary relationship${hidden === 1 ? " is" : "s are"} not drawn.`) : null);
    }
    function choose(n) {
      chosen = n ? n.key : null;
      const near = new Set([chosen]);
      for (const e of shown.edges) if (e.src === chosen) near.add(e.dst); else if (e.dst === chosen) near.add(e.src);
      shown.nodes.forEach((x, i) => { marks[i].classList.toggle("faded", !!n && !near.has(x.key)); marks[i].classList.toggle("chosen", x.key === chosen); });
      shown.edges.forEach((e, i) => lines[i].classList.toggle("faded", !!n && e.src !== chosen && e.dst !== chosen));
      if (n) describe(n); else hint();
      place();
    }
    function hint() {
      const paths = data.attack_paths || [], by = new Map(data.nodes.map((x) => [x.key, x])), nice = (k) => { const x = by.get(k); return x ? nameOf(x) : k.replace(/^\w+:/, ""); };
      fill(h("p.small.muted", "Choose a mark to see what it is and what it is connected to. Drag to move, use the buttons or Ctrl and the mouse wheel to zoom."),
        paths.length ? h("div", h("h4", "Possible ways to critical systems"), h("ul.small.links", paths.slice(0, compact ? 4 : 8).map((p) => h("li", p.map((k, i) => [i ? " \u2192 " : "", by.has(k) && shown.nodes.some((x) => x.key === k) ? h("button.linkish", { type: "button", on: { click: () => choose(by.get(k)) } }, nice(k)) : nice(k)]))))) : null);
    }
    function draw() {
      shown = pick(data, select.value); chosen = null;
      counts.textContent = `${shown.nodes.length} of ${data.nodes.length} entities`;
      if (!shown.nodes.length) { drawing.replaceChildren(svg("text", { x: 24, y: 36 }, data.nodes.length ? "Nothing suspicious here. Choose another view above." : "Nothing is recorded about connections here.")); marks = lines = labels = []; pos = []; hint(); return; }
      const [W, H] = size();
      pos = layout(shown.nodes, shown.edges, W / H);
      lines = shown.edges.map((e) => svg("line", { class: "edge " + cls(e.status) }, svg("title", {}, e.all.slice(0, 5).map(times).join("\n"))));
      labels = [];
      marks = shown.nodes.map((n) => {
        const name = nameOf(n), label = svg("text", {}, name.length > 24 ? name.slice(0, 23) + "\u2026" : name); labels.push(label);
        const g = svg("g", { class: "node " + cls(n.status), tabindex: "0", role: "button", "aria-label": `${n.type.replace(/_/g, " ")} ${name}, ${WORDS[n.status] || n.status}` }, svg("title", {}, `${n.type.replace(/_/g, " ")}: ${name}\n${WORDS[n.status] || n.status}, risk ${Math.round(riskOf(n))}`), mark(n), label);
        g.addEventListener("click", () => { if (!moved) choose(n); });
        g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); choose(n); } });
        return g;
      });
      const top = shown.edges.map((e, i) => i).sort((a, b) => RANK[shown.edges[a].status] - RANK[shown.edges[b].status]);
      drawing.replaceChildren(svg("g", {}, top.map((i) => lines[i])), svg("g", {}, marks));
      hint(); fit();
    }

    let grab = null, moved = false;                    // drag the background, or anything on it, to move the picture
    drawing.addEventListener("pointerdown", (ev) => { grab = [ev.clientX, ev.clientY, view.x, view.y]; moved = false; });
    drawing.addEventListener("pointermove", (ev) => {
      if (!grab || !ev.buttons || !marks.length) return;
      const dx = ev.clientX - grab[0], dy = ev.clientY - grab[1];
      if (!moved && Math.hypot(dx, dy) < 4) return;
      moved = true; view.x = grab[2] + dx; view.y = grab[3] + dy; place();
    });
    drawing.addEventListener("click", (ev) => { if (ev.target === drawing && !moved && marks.length) choose(null); });
    drawing.addEventListener("wheel", (ev) => { if (!ev.ctrlKey || !marks.length) return; ev.preventDefault(); const b = drawing.getBoundingClientRect(); zoom(ev.deltaY < 0 ? 1.2 : 1 / 1.2, ev.clientX - b.x, ev.clientY - b.y); }, { passive: false });
    select.value = level; select.addEventListener("change", draw);
    const button = (text, label, fn) => h("button.ghost.small", { type: "button", title: label, "aria-label": label, on: { click: () => { if (marks.length) fn(); } } }, text);
    const legend = h("div.legendrow", ["alerted", "at-risk", "new", "baseline"].map((s) => h("span", h("i.swatch." + cls(s)), window.ALA.sentence(WORDS[s]))),
      compact ? null : h("span", "\u25cf user or program, \u25a0 computer or cloud, \u25c6 address, \u25b2 domain"), h("span", h("i.dash"), "New connection"));
    const panel = h("div.graphpanel", h("div.row", select, counts, h("span.grow"), button("\u2212", "Zoom out", () => zoom(1 / 1.3)), button("+", "Zoom in", () => zoom(1.3)), button("Fit", "Show the whole graph", fit)), legend, drawing, details);
    let width = 0;                                     // draws once it has a width, and again when the width changes
    const watch = new ResizeObserver(() => { const w = drawing.clientWidth; if (!w || Math.abs(w - width) < 24) return; const first = !width; width = w; if (first) draw(); else if (marks.length) fit(); });
    watch.observe(drawing); window.ALA.onLeave(() => watch.disconnect());
    return panel;
  }

  window.ALAGraph = { mount, pick, layout };
})();
