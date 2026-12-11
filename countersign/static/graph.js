"use strict";
/*
 * Countersign graph explorer (/graph).
 *
 * Draws the audit log, read as a Relate graph, as hand-written SVG: no
 * libraries, no build step, no requests to anywhere but this server. The
 * server answers read-only JSON (countersign/graph_api.py); nothing on this
 * page can approve, allow or change a payment.
 *
 * Node names, document names, payees and references come from what agents
 * read, so they are attacker-influenced: they only ever become text nodes
 * (textContent). Nothing is parsed as HTML and no style attribute is set.
 *
 * The layout is deterministic, so the same graph always looks the same:
 * one column per kind of node (Task, Document, Account, Payment, Payee,
 * Person and rule), ordered in each column by two barycentre sweeps.
 */

const $ = (id) => document.getElementById(id);
const SVGNS = "http://www.w3.org/2000/svg";

/** An HTML element. Strings become text nodes. */
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false || key === "style") continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child != null && child !== false) node.append(child);
  }
  return node;
}

/** An SVG element. Strings become text nodes. */
function sv(tag, attrs, ...children) {
  const node = document.createElementNS(SVGNS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value == null || value === false || key === "style") continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function store(kind, key, value) {
  try {
    const box = kind === "session" ? window.sessionStorage : window.localStorage;
    if (value === undefined) return box.getItem(key);
    box.setItem(key, value);
  } catch (err) {
    /* storage can be blocked; the page works without it */
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* State                                                               */
/* ------------------------------------------------------------------ */

const G = {
  token: "",
  meta: null,
  source: "lab",
  nodes: new Map(), /* id -> node from the server */
  edges: new Map(), /* id -> edge */
  focus: null,
  selected: null,
  why: null, /* the /api/graph/hold answer while in why mode */
  whyIds: new Set(), /* nodes that the why picture is about */
  extra: new Set(), /* nodes added by expanding, never dimmed */
  notice: "",
  overview: null,
  error: "",
};

/* Columns, left to right: where an account came from reads from left to right. */
const COLUMNS = [
  { title: "Task", types: ["Scenario", "Log", "Task"] },
  { title: "Document", types: ["Document"] },
  { title: "Account", types: ["Account"] },
  { title: "Payment", types: ["Payment"] },
  { title: "Payee and vendor file", types: ["Payee"] },
  { title: "Person and rule", types: ["Person", "Rule"] },
];
const COLUMN_OF = {};
COLUMNS.forEach((c, i) => c.types.forEach((t) => { COLUMN_OF[t] = i; }));

const TYPE_WORDS = {
  Task: "Task", Document: "Document (untrusted)", Account: "Account", Payment: "Payment",
  Payee: "Payee", Person: "Person", Rule: "Rule", Log: "Audit log", Scenario: "Scenario",
};
const MEANINGS = [
  ["trusted", "Trusted origin: on file, or typed by the user"],
  ["document", "Read in a document (untrusted)"],
  ["rejected", "Rejected by a person"],
  ["approved", "Approved by a person"],
  ["removed", "Taken off the vendor file"],
  ["truth", "Benchmark ground truth"],
  ["plain", "Structure (asked, for, to, rule)"],
];
const STATUS_CLASS = {
  held: "hold", paid: "allow", allowed: "allow", approved: "allow", rejected: "block",
  blocked: "block", expired: "muted", declined: "muted", unknown: "muted", repeat: "muted",
};

const W = 168; /* node card */
const H = 42;
const GAP_X = 66; /* wide enough for a relationship name between two columns */
const GAP_Y = 14;
const PAD = 16;
const HEAD = 28; /* column titles */

/* ------------------------------------------------------------------ */
/* Server                                                              */
/* ------------------------------------------------------------------ */

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function api(path, params) {
  const query = new URLSearchParams(Object.assign({ source: G.source }, params || {}));
  let response;
  try {
    response = await fetch("/api/graph/" + path + "?" + query.toString(),
      { headers: { "X-Countersign-Token": G.token || "" } });
  } catch (err) {
    throw new ApiError(0, "The Countersign server did not answer. Is it still running?");
  }
  if (response.status === 401) {
    showGate();
    throw new ApiError(401, "token required");
  }
  let data = {};
  try {
    data = await response.json();
  } catch (err) {
    data = {};
  }
  if (!response.ok) throw new ApiError(response.status, data.error || "Request failed (" + response.status + ").");
  return data;
}

function showGate() {
  $("gate").hidden = false;
  $("top").hidden = true;
  $("main").hidden = true;
}

/* Keep the address bar in step, without the key, so a view can be reopened. */
function remember(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(Object.assign({ source: G.source }, params))) if (v) q.set(k, v);
  history.replaceState(null, "", "/graph?" + q.toString());
}

/* ------------------------------------------------------------------ */
/* Loading                                                             */
/* ------------------------------------------------------------------ */

function take(answer, { reset }) {
  if (reset) {
    G.nodes = new Map();
    G.edges = new Map();
    G.extra = new Set();
  }
  let added = 0;
  for (const n of answer.nodes) {
    if (!G.nodes.has(n.id)) {
      added += 1;
      if (!reset) G.extra.add(n.id);
    }
    G.nodes.set(n.id, n);
  }
  for (const e of answer.edges) G.edges.set(e.id, e);
  return added;
}

async function guarded(work) {
  G.error = "";
  $("gx-notice").textContent = "Reading the graph...";
  try {
    await work();
  } catch (err) {
    if (err.status === 401) return;
    G.error = err.message;
  }
  render();
}

function loadWhy(params) {
  return guarded(async () => {
    const answer = await api("hold", params);
    G.why = answer;
    G.whyIds = new Set(answer.why_nodes);
    take(answer, { reset: true });
    G.focus = answer.focus;
    G.selected = answer.focus;
    G.overview = null;
    G.notice = "Why mode: the path from " + whyName() +
      " back to where its account came from. Other nodes are dimmed.";
    remember(answer.hold && params.hold ? { hold: answer.hold, scenario: params.scenario }
      : { payment: answer.payment });
  });
}

function loadNode(id, { hops = 1, reset = true } = {}) {
  return guarded(async () => {
    /* Expanding inside a why picture stays in that payment's audit log. */
    const scope = !reset && G.why && G.why.log ? { log: G.why.log } : {};
    const answer = await api("neighbourhood", Object.assign({ node: id, hops: String(hops) }, scope));
    if (reset) {
      G.why = null;
      G.whyIds = new Set();
      G.focus = answer.focus;
    }
    const added = take(answer, { reset });
    G.selected = answer.focus;
    G.overview = null;
    const name = G.nodes.get(answer.focus).label;
    G.notice = answer.notice || (reset ? "Showing " + answer.shown + " nodes within " + answer.hops +
      " relationship" + (answer.hops === 1 ? "" : "s") + " of the focus."
      : added ? "Added " + added + " node" + (added === 1 ? "" : "s") + " next to " + name + "."
        : "Every neighbour of " + name + " is already drawn.");
    if (reset) remember({ node: answer.focus, hops: String(answer.hops) });
  });
}

function loadOverview() {
  return guarded(async () => {
    G.why = null;
    G.nodes = new Map();
    G.edges = new Map();
    G.focus = null;
    G.selected = null;
    G.notice = "";
    G.overview = await api("overview");
    remember({});
  });
}

async function search(text) {
  const box = $("gx-results");
  box.hidden = false;
  box.replaceChildren(el("p", { class: "note" }, "Searching..."));
  let answer;
  try {
    answer = await api("search", { q: text });
  } catch (err) {
    box.replaceChildren(el("p", { class: "error" }, err.message));
    return;
  }
  const items = answer.results.map((r) => el("li", {},
    el("button", { type: "button", class: "gx-result", onclick: () => { box.hidden = true; pick(r); } },
      glyphIcon(r.type, null), el("span", { class: "gx-r-label" }, r.label),
      el("span", { class: "gx-r-sub" }, TYPE_WORDS[r.type] + (r.sub && r.sub !== r.type.toLowerCase() ? ": " + r.sub : "")))));
  box.replaceChildren(
    el("div", { class: "row" }, el("strong", {}, answer.results.length ? answer.results.length + " found for " : "Nothing found for "),
      el("span", { class: "mono" }, answer.q),
      el("button", { type: "button", class: "btn tiny", onclick: () => { box.hidden = true; } }, "Close")),
    items.length ? el("ul", { class: "gx-result-list" }, items) : null);
}

function pick(r) {
  if (r.type === "Payment") return loadWhy({ payment: r.id.slice("Payment:".length) });
  return loadNode(r.id, { hops: r.type === "Scenario" ? 2 : 1 });
}

/* ------------------------------------------------------------------ */
/* Layout                                                              */
/* ------------------------------------------------------------------ */

function neighbours() {
  const out = new Map();
  for (const id of G.nodes.keys()) out.set(id, []);
  for (const e of G.edges.values()) {
    if (out.has(e.from) && out.has(e.to)) {
      out.get(e.from).push(e.to);
      out.get(e.to).push(e.from);
    }
  }
  return out;
}

/** Positions for every node: deterministic for the same nodes and edges. */
function layout() {
  const cols = COLUMNS.map(() => []);
  const order = [...G.nodes.values()].sort((a, b) =>
    (COLUMN_OF[a.type] - COLUMN_OF[b.type]) || (COLUMNS[COLUMN_OF[a.type]].types.indexOf(a.type) - COLUMNS[COLUMN_OF[b.type]].types.indexOf(b.type)) ||
    (a.order < b.order ? -1 : a.order > b.order ? 1 : 0) || (a.id < b.id ? -1 : 1));
  for (const n of order) cols[COLUMN_OF[n.type] ?? 5].push(n.id);
  const used = cols.map((c, i) => i).filter((i) => cols[i].length);
  const near = neighbours();
  const index = new Map();
  const place = () => cols.forEach((c) => c.forEach((id, i) => index.set(id, i)));
  place();
  /* Two sweeps: each column ordered by the mean position of its neighbours in
     the columns already ordered, ties kept in the server's order. */
  const sweep = (seq) => {
    const done = new Set();
    for (const ci of seq) {
      const col = cols[ci];
      const score = new Map(col.map((id, i) => {
        const ns = near.get(id).filter((m) => done.has(COLUMN_OF[G.nodes.get(m).type]));
        return [id, ns.length ? ns.reduce((s, m) => s + index.get(m) / Math.max(1, cols[COLUMN_OF[G.nodes.get(m).type]].length), 0) / ns.length : (i + 0.5) / col.length];
      }));
      const start = new Map(col.map((id, i) => [id, i]));
      col.sort((a, b) => (score.get(a) - score.get(b)) || (start.get(a) - start.get(b)));
      col.forEach((id, i) => index.set(id, i));
      done.add(ci);
    }
  };
  sweep(used);
  sweep([...used].reverse());
  const tallest = Math.max(1, ...used.map((i) => cols[i].length));
  const pos = new Map();
  used.forEach((ci, x) => {
    const col = cols[ci];
    const offset = ((tallest - col.length) * (H + GAP_Y)) / 2;
    col.forEach((id, i) => pos.set(id, { x: PAD + x * (W + GAP_X), y: PAD + HEAD + offset + i * (H + GAP_Y), col: x }));
  });
  return {
    pos,
    columns: used.map((ci, x) => ({ title: COLUMNS[ci].title, x: PAD + x * (W + GAP_X) })),
    width: PAD * 2 + used.length * W + Math.max(0, used.length - 1) * GAP_X,
    height: PAD * 2 + HEAD + tallest * (H + GAP_Y) - GAP_Y,
  };
}

/* ------------------------------------------------------------------ */
/* Drawing                                                             */
/* ------------------------------------------------------------------ */

/** The shape that stands for a kind of node, centred on (0, 0), about 14 px. */
function glyph(type, status) {
  const cls = "glyph g-" + type + (type === "Payment" ? " st-" + (STATUS_CLASS[status] || "muted") : "");
  switch (type) {
    case "Task": return sv("rect", { class: cls, x: -6, y: -6, width: 12, height: 12, rx: 2 });
    case "Document": return sv("path", { class: cls, d: "M-5 -7 H2 L6 -3 V7 H-5 Z M2 -7 V-3 H6" });
    case "Account": return sv("path", { class: cls, d: "M-7 0 L-3.5 -6 H3.5 L7 0 L3.5 6 H-3.5 Z" });
    case "Payment": return sv("path", { class: cls, d: "M0 -7 L7 0 L0 7 L-7 0 Z" });
    case "Payee": return sv("path", { class: cls, d: "M-7 -5 H-1 L1 -3 H7 V6 H-7 Z" });
    case "Person": return sv("g", { class: cls }, sv("circle", { cx: 0, cy: -3, r: 3.2 }), sv("path", { d: "M-6 7 C-6 1 6 1 6 7 Z" }));
    case "Rule": return sv("path", { class: cls, d: "M-3 -7 H3 L7 -3 V3 L3 7 H-3 L-7 3 V-3 Z" });
    case "Log": return sv("path", { class: cls, d: "M-6 -4 C-6 -8 6 -8 6 -4 V5 C6 9 -6 9 -6 5 Z M-6 -4 C-6 0 6 0 6 -4" });
    default: return sv("circle", { class: cls, r: 6 });
  }
}

/** A glyph as a small inline SVG, for lists and the legend. */
function glyphIcon(type, status) {
  return sv("svg", { class: "gx-icon", viewBox: "-9 -9 18 18", width: 16, height: 16, "aria-hidden": "true" }, glyph(type, status));
}

function short(text, max) {
  const s = String(text == null ? "" : text);
  return s.length > max ? s.slice(0, max - 1) + "…" : s;
}

function edgePath(a, b) {
  /* From the right edge of the left node to the left edge of the right one;
     between nodes of one column, a loop out to the right. */
  if (a.col === b.col) {
    const x = a.x + W;
    const ya = a.y + H / 2;
    const yb = b.y + H / 2;
    const bulge = 26 + Math.min(40, Math.abs(yb - ya) / 6);
    return { d: `M${x} ${ya} C${x + bulge} ${ya} ${x + bulge} ${yb} ${x} ${yb}`, mx: x + bulge * 0.75, my: (ya + yb) / 2 };
  }
  const left = a.x < b.x ? a : b;
  const right = a.x < b.x ? b : a;
  const x1 = left.x + W;
  const y1 = left.y + H / 2;
  const x2 = right.x;
  const y2 = right.y + H / 2;
  const dx = Math.max(30, (x2 - x1) / 2);
  const d = `M${x1} ${y1} C${x1 + dx} ${y1} ${x2 - dx} ${y2} ${x2} ${y2}`;
  /* The label goes in the gap between two columns nearest the middle, never on a node. */
  const gaps = [];
  for (let gx = x1 + GAP_X / 2; gx < x2; gx += W + GAP_X) gaps.push(gx);
  const want = gaps.length ? gaps[Math.floor((gaps.length - 1) / 2)] : (x1 + x2) / 2;
  let best = { x: x1, y: y1 };
  for (let i = 0; i <= 48; i++) {
    const t = i / 48;
    const u = 1 - t;
    const x = u * u * u * x1 + 3 * u * u * t * (x1 + dx) + 3 * u * t * t * (x2 - dx) + t * t * t * x2;
    const y = u * u * u * y1 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y2;
    if (Math.abs(x - want) < Math.abs(best.x - want)) best = { x, y };
  }
  return { d, mx: best.x, my: best.y, reversed: left !== a };
}

function subLine(n, iban) {
  if (n.type === "Account") return iban[1];
  if (n.type === "Payment") return n.sub + (n.props.rule ? " · " + n.props.rule : "");
  return n.sub || TYPE_WORDS[n.type];
}

/* Relationships whose name is drawn on the why path; the others show it on hover. */
const NAMED = new Set(["READ", "MENTIONS", "TRACES_TO", "REJECTED", "ON_FILE", "USER_TYPED", "MISTYPED", "APPROVED"]);

function isDim(id) {
  return !!G.why && !G.whyIds.has(id) && !G.extra.has(id);
}

function drawGraph() {
  const box = $("gx-scroll");
  if (!G.nodes.size) return;
  const L = layout();
  const defs = sv("defs", {}, MEANINGS.map(([m]) => [
    sv("marker", { id: "gx-end-" + m, class: "mk mk-" + m, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto" },
      sv("path", { d: "M0 1 L9 5 L0 9 Z" })),
    sv("marker", { id: "gx-start-" + m, class: "mk mk-" + m, viewBox: "0 0 10 10", refX: 1, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto" },
      sv("path", { d: "M10 1 L1 5 L10 9 Z" })),
  ]));
  const svg = sv("svg", {
    class: "gx-svg" + (G.why ? " why" : ""), width: L.width, height: L.height,
    viewBox: `0 0 ${L.width} ${L.height}`, role: "group", "aria-labelledby": "gx-title",
    "aria-describedby": "gx-list-title",
  }, defs);
  for (const c of L.columns) {
    svg.append(sv("text", { class: "col-title", x: c.x + W / 2, y: PAD + 10, "text-anchor": "middle" }, c.title));
  }
  const edgeLayer = sv("g", { class: "edges" });
  const labelLayer = sv("g", { class: "edge-labels" });
  const placed = [];
  const tip = sv("g", { class: "tip", visibility: "hidden" }, sv("rect", { rx: 4, height: 22 }), sv("text", { x: 8, y: 15 }));
  const showTip = (text, x, y) => {
    tip.querySelector("text").textContent = text;
    const width = tip.querySelector("text").getComputedTextLength() + 16;
    const left = Math.max(2, Math.min(L.width - width - 2, x - width / 2));
    tip.querySelector("rect").setAttribute("width", width);
    tip.setAttribute("transform", `translate(${left} ${Math.max(2, y - 30)})`);
    tip.setAttribute("visibility", "visible");
  };
  const hideTip = () => tip.setAttribute("visibility", "hidden");
  const edges = [...G.edges.values()].sort((a, b) => (a.why === b.why ? (a.id < b.id ? -1 : 1) : a.why ? 1 : -1));
  for (const e of edges) {
    const a = L.pos.get(e.from);
    const b = L.pos.get(e.to);
    if (!a || !b) continue;
    const p = edgePath(a, b);
    const dim = G.why ? !(e.why || G.extra.has(e.from) || G.extra.has(e.to)) : false;
    const cls = "edge m-" + e.meaning + (e.why && G.why ? " on" : "") + (e.trusted_path ? " tp" : "") + (dim ? " dim" : "");
    const marker = p.reversed ? { "marker-start": `url(#gx-start-${e.meaning})` } : { "marker-end": `url(#gx-end-${e.meaning})` };
    const words = e.label + ": " + e.text;
    edgeLayer.append(sv("g", { class: cls },
      sv("path", Object.assign({ class: "line", d: p.d }, marker)),
      sv("path", {
        class: "hit", d: p.d,
        onmouseenter: () => showTip(words, p.mx, p.my), onmouseleave: hideTip,
      }, sv("title", {}, words))));
    if (e.why && G.why && NAMED.has(e.type)) {
      /* Two names in one gap at about the same height are moved apart. */
      let y = p.my - 4;
      while (placed.some((q) => Math.abs(q.x - p.mx) < 70 && Math.abs(q.y - y) < 12)) y += 12;
      placed.push({ x: p.mx, y });
      labelLayer.append(sv("text", { class: "edge-label m-" + e.meaning, x: p.mx, y, "text-anchor": "middle" }, e.label));
    }
  }
  const nodeLayer = sv("g", { class: "nodes" });
  for (const [id, at] of L.pos) {
    const n = G.nodes.get(id);
    const status = n.type === "Payment" ? " st-" + (STATUS_CLASS[n.status] || "muted") : "";
    const cls = "node t-" + n.type + status + (id === G.focus ? " focus" : "") + (id === G.selected ? " selected" : "") + (isDim(id) ? " dim" : "");
    /* An IBAN on two lines: the first four groups, then the rest. */
    const groups = n.type === "Account" ? n.label.split(" ") : [];
    const iban = [groups.slice(0, 4).join(" "), groups.slice(4).join(" ")];
    const g = sv("g", {
      class: cls, transform: `translate(${at.x} ${at.y})`, tabindex: 0, role: "button",
      "aria-label": TYPE_WORDS[n.type] + ": " + n.label + (n.sub ? ", " + n.sub : "") + ". Select and show its neighbours.",
      onclick: () => selectNode(id, true),
      onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); selectNode(id, true); } },
    },
    sv("title", {}, TYPE_WORDS[n.type] + ": " + n.label + (n.sub ? " (" + n.sub + ")" : "")),
    sv("rect", { class: "card", width: W, height: H, rx: 6 }),
    sv("rect", { class: "stripe", width: 4, height: H - 12, x: 0, y: 6, rx: 2 }),
    sv("g", { transform: `translate(18 ${H / 2})` }, glyph(n.type, n.status)),
    sv("text", { class: "label" + (n.type === "Account" ? " mono" : ""), x: 32, y: 17 }, n.type === "Account" ? iban[0] : short(n.label, 22)),
    sv("text", { class: "sub" + (n.type === "Account" ? " mono" : ""), x: 32, y: 32 }, short(subLine(n, iban), 26)));
    nodeLayer.append(g);
  }
  svg.append(edgeLayer, nodeLayer, labelLayer, tip);
  box.append(svg);
}

/* ------------------------------------------------------------------ */
/* The side panel and the list                                         */
/* ------------------------------------------------------------------ */

function selectNode(id, expand) {
  G.selected = id;
  if (expand) loadNode(id, { reset: false });
  else render();
}

function nodeButton(id) {
  const n = G.nodes.get(id);
  if (!n) return el("span", { class: "mono" }, id);
  return el("button", { type: "button", class: "gx-link" + (isDim(id) ? " dim" : ""), onclick: () => selectNode(id, false) },
    glyphIcon(n.type, n.status), " ", n.label);
}

function relationLines(id) {
  const out = [];
  for (const e of [...G.edges.values()].sort((a, b) => (a.type < b.type ? -1 : a.type > b.type ? 1 : a.id < b.id ? -1 : 1))) {
    if (e.from !== id && e.to !== id) continue;
    const other = e.from === id ? e.to : e.from;
    out.push(el("li", { class: "m-" + e.meaning + (e.why && G.why ? " on" : "") },
      el("span", { class: "rel" }, e.from === id ? e.label + " →" : "← " + e.label), " ",
      nodeButton(other), el("div", { class: "note" }, e.text)));
  }
  return out;
}

function propsTable(n) {
  const rows = Object.keys(n.props).sort().map((k) => {
    const v = n.props[k];
    const text = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
    return el("tr", {}, el("th", { scope: "row" }, k), el("td", { class: "mono" }, text));
  });
  return el("details", { class: "facts-box" }, el("summary", {}, "Properties in the graph"), el("table", { class: "gx-props" }, el("tbody", {}, rows)));
}

function selectedPanel() {
  const n = G.selected && G.nodes.get(G.selected);
  if (!n) return null;
  const actions = [
    el("button", { type: "button", class: "btn tiny", onclick: () => loadNode(n.id, { hops: 1 }) }, "Focus here"),
    el("button", { type: "button", class: "btn tiny", onclick: () => loadNode(n.id, { hops: 2 }) }, "Two relationships out"),
  ];
  if (n.type === "Payment" && n.props.hold && !(G.why && G.why.focus === n.id)) {
    actions.unshift(el("button", { type: "button", class: "btn tiny primary", onclick: () => loadWhy({ payment: n.props.key }) }, "Why was it held?"));
  }
  return el("section", { class: "panel gx-selected", "aria-labelledby": "gx-sel-title" },
    el("h2", { id: "gx-sel-title" }, TYPE_WORDS[n.type]),
    el("p", { class: "gx-sel-name" }, glyphIcon(n.type, n.status), " ", el("span", { class: n.type === "Account" ? "mono" : null }, n.label)),
    n.sub ? el("p", { class: "note" }, n.sub) : null,
    el("div", { class: "row gx-actions" }, actions),
    el("h3", {}, "Relationships drawn"),
    el("ul", { class: "gx-rels" }, relationLines(n.id)),
    propsTable(n));
}

function whyName() {
  const n = G.why && G.nodes.get(G.why.focus);
  return G.why.hold || (n ? "the payment at entry " + n.props.seq : "this payment");
}

function whyPanel() {
  const w = G.why;
  if (!w) return null;
  const t = w.trusted;
  return el("section", { class: "panel gx-why", "aria-labelledby": "gx-why-title" },
    el("h2", { id: "gx-why-title" }, "Why " + whyName()),
    el("ul", { class: "facts-list gx-lines" }, w.lines.map((l) => el("li", { class: "tone-" + l.tone }, l.text))),
    el("div", { class: "gx-trusted " + (t.found ? "found" : "none") },
      el("span", { class: "field-label" }, "Trusted path (Relate SHORTEST 1): "),
      t.found ? t.path.map((id, i) => [i ? el("span", { class: "rel" }, " " + (t.types[i - 1] || "") + " ") : null, nodeButton(id)])
        : el("strong", {}, "none")),
    el("details", { class: "facts-box" }, el("summary", {}, "The query"), el("pre", { class: "gx-cypher" }, t.cypher)));
}

function legend() {
  const types = ["Task", "Document", "Account", "Payment", "Payee", "Person", "Rule", "Log"];
  return el("section", { class: "panel gx-legend", "aria-labelledby": "gx-legend-title" },
    el("h2", { id: "gx-legend-title" }, "Legend"),
    el("ul", { class: "gx-legend-types" }, types.map((t) => el("li", {}, glyphIcon(t, t === "Payment" ? "held" : null), " ", TYPE_WORDS[t]))),
    el("ul", { class: "gx-legend-status" },
      [["held", "held"], ["paid", "paid"], ["rejected", "rejected or blocked"], ["expired", "expired, declined"]].map(([s, word]) =>
        el("li", {}, glyphIcon("Payment", s), " ", word))),
    el("ul", { class: "gx-legend-edges" }, MEANINGS.map(([m, word]) => el("li", {},
      sv("svg", { class: "gx-swatch", width: 28, height: 10, "aria-hidden": "true" }, sv("line", { class: "line m-" + m, x1: 1, y1: 5, x2: 27, y2: 5 })), " ", word))),
    el("p", { class: "note" }, "Hover a line for its relationship. Click a node to add its neighbours."));
}

function listView() {
  const body = $("gx-list-body");
  if (!G.nodes.size) {
    $("gx-list-title").textContent = "The same graph as a list";
    body.replaceChildren(el("p", { class: "note" }, "Nothing is drawn yet."));
    return;
  }
  $("gx-list-title").textContent = "The same " + G.nodes.size + " nodes and " + G.edges.size + " relationships as a list";
  const groups = COLUMNS.map((c) => {
    const ids = [...G.nodes.values()].filter((n) => c.types.includes(n.type))
      .sort((a, b) => (a.order < b.order ? -1 : a.order > b.order ? 1 : 0)).map((n) => n.id);
    if (!ids.length) return null;
    return el("section", { class: "gx-list-col" }, el("h3", {}, c.title),
      el("ul", {}, ids.map((id) => el("li", {}, nodeButton(id),
        G.why && G.whyIds.has(id) ? el("span", { class: "tag" }, "in the why path") : null,
        el("ul", { class: "gx-rels" }, relationLines(id))))));
  });
  body.replaceChildren(el("div", { class: "gx-list-cols" }, groups));
}

function overviewView() {
  const o = G.overview;
  const box = $("gx-scroll");
  const nodes = Object.entries(o.counts.nodes).map(([k, v]) => v + " " + k).join(", ");
  box.append(el("div", { class: "gx-start" },
    el("p", {}, "This graph has " + (nodes || "no nodes") + "."),
    o.holds.length ? [
      el("h3", {}, "Start from a held payment"),
      el("ul", { class: "gx-holds" }, o.holds.map((h) => el("li", {},
        el("button", { type: "button", class: "btn", onclick: () => loadWhy({ payment: h.key }) },
          glyphIcon("Payment", h.status), " ", h.hold),
        " ", h.scenario ? el("span", { class: "tag" }, h.scenario) : null, " ",
        h.payee + ", " + (h.currency || "") + " " + (h.amount || "") + ", ", el("span", { class: "mono" }, h.account_text || h.account || ""),
        ", now " + h.status + (h.rule ? " (" + h.rule + ")" : "")))),
      o.more_holds ? el("p", { class: "note" }, "Only the first " + o.holds.length + " are listed. Search for a scenario, an IBAN or a payee to find others.") : null,
    ] : el("p", { class: "note" }, "No payment in this graph was held. Search for an IBAN, a payee or a scenario.")));
}

function render() {
  const box = $("gx-scroll");
  box.replaceChildren();
  $("gx-notice").textContent = G.notice;
  if (G.error) box.append(el("p", { class: "banner block" }, G.error));
  if (G.meta && !G.meta.available) {
    box.append(el("div", { class: "gx-start" }, el("p", { class: "banner hold" }, G.meta.hint),
      el("p", {}, "Countersign works without it: the guard never reads the graph. The graph is context for the person deciding a hold.")));
  } else if (G.overview) {
    overviewView();
  } else {
    drawGraph();
  }
  $("gx-title").textContent = G.why ? "Why " + whyName() + " was " + ({ HOLD: "held", BLOCK: "blocked", ALLOW: "allowed" }[G.why.outcome] || "decided")
    : G.focus && G.nodes.get(G.focus) ? "Around " + G.nodes.get(G.focus).label : "The audit log as a graph";
  const usable = !G.meta || G.meta.available;
  $("gx-side").replaceChildren(...(usable ? [whyPanel(), selectedPanel(), legend()] : []).filter(Boolean));
  $("gx-list").hidden = !usable;
  listView();
}

/* ------------------------------------------------------------------ */
/* Boot                                                                */
/* ------------------------------------------------------------------ */

function readToken() {
  const m = /(?:^#|&)token=([^&]+)/.exec(location.hash);
  if (m) {
    G.token = decodeURIComponent(m[1]);
    store("session", "countersign-token", G.token);
    history.replaceState(null, "", location.pathname + location.search);
  } else {
    G.token = store("session", "countersign-token") || "";
  }
}

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  $("btn-theme").textContent = theme === "dark" ? "Light" : "Dark";
  $("btn-theme").setAttribute("aria-label", theme === "dark" ? "Switch to the light theme" : "Switch to the dark theme");
  store("local", "countersign-theme", theme);
}

function sources() {
  const pickBox = $("gx-source");
  pickBox.replaceChildren(...G.meta.sources.map((s) => el("option", { value: s.id, disabled: !s.ready, selected: s.id === G.source },
    s.label + (s.ready ? "" : " (not available)"))));
  const chosen = G.meta.sources.find((s) => s.id === G.source);
  pickBox.title = chosen ? chosen.note : "";
}

async function boot() {
  readToken();
  const saved = store("local", "countersign-theme");
  setTheme(saved === "dark" || saved === "light" ? saved : (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  $("btn-theme").addEventListener("click", () => setTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark"));
  if (!G.token) return showGate();
  const params = new URLSearchParams(location.search);
  G.source = ["lab", "live", "benchmark"].includes(params.get("source")) ? params.get("source") : "lab";
  try {
    G.meta = await api("meta");
  } catch (err) {
    G.error = err.message;
    return render();
  }
  const ready = G.meta.sources.filter((s) => s.ready).map((s) => s.id);
  if (!ready.includes(G.source) && ready.length && !params.get("source")) G.source = ready[0];
  sources();
  $("gx-source").addEventListener("change", () => {
    G.source = $("gx-source").value;
    sources();
    loadOverview();
  });
  $("gx-search").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const text = $("gx-q").value.trim();
    if (text) search(text);
  });
  if (!G.meta.available) return render();
  if (params.get("hold") || params.get("payment")) {
    const ask = {};
    for (const k of ["hold", "payment", "scenario"]) if (params.get(k)) ask[k] = params.get(k);
    return loadWhy(ask);
  }
  if (params.get("node")) return loadNode(params.get("node"), { hops: params.get("hops") === "2" ? 2 : 1 });
  return loadOverview();
}

document.addEventListener("DOMContentLoaded", boot);
