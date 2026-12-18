// CodeGuardian AI console. No framework and no build step. Text from scans is untrusted, so the page is
// built with DOM nodes only: innerHTML is never used.
const $ = (s) => document.querySelector(s);
const main = $("#main");
let timer, page = 0;

function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "style") for (const [p, x] of Object.entries(v)) e.style.setProperty(p, x);
    else if (k === "tip") e.dataset.tip = v;
    else e.setAttribute(k === "cls" ? "class" : k, v === true ? "" : v);
  }
  return fill(e, kids);
}
function fill(el, ...kids) {
  el.replaceChildren(...kids.flat(9).filter((k) => k != null && k !== false && k !== true).map((k) => (k instanceof Node ? k : String(k))));
  return el;
}

// ------------------------------------------------------------------ requests
const key = { get: () => sessionStorage.getItem("cg-key") || "", set: (v) => sessionStorage.setItem("cg-key", v) };
async function req(path, opt = {}) {
  const headers = { ...(key.get() && { "X-API-Key": key.get() }), ...(opt.body && { "Content-Type": "application/json" }) };
  const r = await fetch(path, { ...opt, headers, body: opt.body && JSON.stringify(opt.body) });
  if (r.ok) return r;
  if (r.status === 401 && !$("#dialog").open) askKey();
  const d = (await r.json().catch(() => ({}))).detail;
  throw new Error(Array.isArray(d) ? d.map((x) => `${x.loc.at(-1)}: ${x.msg}`).join("; ") : d || `The server answered ${r.status}`);
}
const get = (p) => req(p).then((r) => r.json());
const send = (method, p, body) => req(p, { method, body }).then((r) => r.json());

function toast(msg) {
  const t = h("div", {}, msg);
  $("#toasts").append(t);
  setTimeout(() => t.remove(), 6000);
}
const act = (fn) => async (ev) => { // run a click or submit handler once, and report any error
  ev.preventDefault();
  const b = ev.submitter || ev.currentTarget;
  b.disabled = true;
  try { await fn(ev); } catch (e) { toast(e.message); } finally { b.disabled = false; }
};
function dialog(title, intro, fields, action, done) {
  const d = $("#dialog");
  fill(d, h("form", { onsubmit: act(async (ev) => { await done(Object.fromEntries(new FormData(ev.target))); d.close(); }) },
    h("h2", { style: { margin: 0 } }, title), intro && h("p", { cls: "muted" }, intro), fields,
    h("div", { cls: "row" }, h("button", { cls: "primary" }, action), h("button", { type: "button", onclick: () => d.close() }, "Cancel"))));
  if (!d.open) d.showModal();
}
function askKey() {
  dialog("API key", "Needed when the service runs outside local mode. It is kept in this browser tab only.",
    h("label", {}, "Key", h("input", { name: "key", type: "password", autocomplete: "off", value: key.get() })), "Use this key",
    async (f) => { key.set(f.key.trim()); route(); });
}

// --------------------------------------------------------------- vocabulary
const SEV = { critical: ["critical", "!"], major: ["serious", "!"], minor: ["warning", "–"], info: ["", "i"] };
const cap = (s) => s && (s[0].toUpperCase() + s.slice(1)).replaceAll("_", " ");
const tag = (cls, icon, text) => h("span", { cls: `tag ${cls}`, "data-i": icon }, text);
const sev = (s) => tag(...SEV[s], cap(s));
const STATUS = { queued: ["", "…", "Queued"], running: ["busy", "…", "Running"], completed: ["good", "✓", "Completed"],
  failed: ["critical", "✕", "Failed"], awaiting_override: ["warning", "!", "Awaiting override"] };
const status = (s) => tag(...(STATUS[s] || ["", "?", s]));
const DECISION = { approve: ["good", "✓", "Approved"], approve_with_warnings: ["good", "✓", "Approved, warnings"],
  block: ["critical", "✕", "Blocked"], approve_override: ["good", "✓", "Approved, override"] };
const decision = (d) => (d ? tag(...(DECISION[d] || ["", "?", d])) : h("span", { cls: "muted" }, "–"));
const STAGES = [["prepare_repo", "Fetch code", "repo-mcp"], ["scan", "Scan", "scanner-agent", "analysis-mcp", "repo-mcp"],
  ["validate_findings", "Validate findings", "validator-agent", "repo-mcp"], ["build_report", "Build report", "report-agent"],
  ["validate_report", "Check report", "report-validator-agent", "repo-mcp"], ["decide_pr", "Decide", "pr-gate-agent"],
  ["publish", "Publish", "orchestrator", "github-mcp"]];
function ago(t) {
  const s = Date.now() / 1000 - t;
  return s < 60 ? "just now" : s < 3600 ? `${(s / 60) | 0} min ago` : s < 86400 ? `${(s / 3600) | 0} h ago` : new Date(t * 1000).toLocaleDateString();
}
const secs = (v) => (v == null ? "–" : `${(+v).toFixed(1)} s`);
const pct = (v) => (v == null ? "–" : `${Math.round(v * 1000) / 10}%`);
const busy = (r) => r.status === "queued" || r.status === "running";
const head = (title, sub, ...right) => h("div", { cls: "head" }, h("div", {}, h("h1", {}, title), sub && h("p", {}, sub)), right.length > 0 && h("div", { cls: "row" }, right));
const panel = (title, ...kids) => h("section", { cls: "panel" }, title && h("h2", {}, title), kids);
const table = (cols, rows, empty) => (rows.length ? h("div", { cls: "wrap" }, h("table", {},
  h("thead", {}, h("tr", {}, cols.map((c) => h("th", { cls: c.endsWith("#") && "num" }, c.replace("#", ""))))),
  h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c, i) => h("td", { cls: cols[i].endsWith("#") && "num" }, c ?? "–"))))))) : h("p", { cls: "empty" }, empty));
const link = (u, text) => (/^https:\/\//.test(u || "") ? h("a", { href: u, target: "_blank", rel: "noopener noreferrer" }, text) : h("span", {}, text));

function md(text) { // headings, lists, tables, bold and code: all the gate summary uses
  const plain = (s) => s.replace(/\\([[\]|*_`<>\\])/g, "$1");
  const inline = (s) => s.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((p) => (p.startsWith("**") ? h("b", {}, p.slice(2, -2)) : p.startsWith("`") ? h("code", {}, p.slice(1, -1)) : plain(p)));
  const out = [], lines = (text || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l.startsWith("|")) {
      const rows = [];
      for (; lines[i]?.startsWith("|"); i++) rows.push(lines[i].split(/(?<!\\)\|/).slice(1, -1).map((c) => c.trim().replaceAll("\\|", "|")));
      i--;
      out.push(table(rows[0], rows.slice(2).map((r) => r.map(inline)), ""));
    } else if (l.startsWith("#")) out.push(h("h3", {}, inline(l.replace(/^#+ /, ""))));
    else if (/^[-*] /.test(l)) out.push(h("p", {}, "• ", inline(l.slice(2))));
    else if (l.trim() && !/^\[[^\]]+\]\([^)]+\)$/.test(l.trim())) out.push(h("p", {}, inline(l)));
  }
  return out;
}

// ------------------------------------------------------------------- charts
document.addEventListener("pointermove", (e) => {
  const t = e.target.closest?.("[data-tip]"), tip = $("#tip");
  tip.hidden = !t;
  if (!t) return;
  tip.textContent = t.dataset.tip;
  tip.style.left = `${Math.min(e.clientX + 12, innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${e.clientY + 18 + tip.offsetHeight > innerHeight ? e.clientY - tip.offsetHeight - 10 : e.clientY + 18}px`;
});
function hbars(rows) { // [label, value, colour, tooltip]
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return rows.map(([l, v, c, tip]) => h("div", { cls: "hbar", tip }, h("span", {}, l), h("i", { style: { width: `${(v / max) * 100}%`, "--c": c } }), h("span", { cls: "num" }, v)));
}
function columns(rows, unit, left, right) { // [value, tooltip]
  const max = Math.max(1, ...rows.map((r) => r[0]));
  return [h("div", { cls: "axis" }, h("span", {}, `${max} ${unit}`)),
    h("div", { cls: "colchart", role: "img", "aria-label": rows.map((r) => r[1]).join("; ") }, rows.map(([v, tip]) => h("div", { tip }, h("i", { style: { height: `${(v / max) * 100}%` } })))),
    h("div", { cls: "axis" }, h("span", {}, left), h("span", {}, right))];
}
const stats = (rows) => h("div", { cls: "stats" }, rows.filter(Boolean).map(([l, v, n]) => h("div", {}, h("span", {}, l), h("strong", { cls: "num" }, v), n && h("span", {}, n))));

// ----------------------------------------------------------------- overview
function serviceMap(sv, active = new Set()) {
  const by = Object.fromEntries((sv?.services || []).map((s) => [s.name, s])), b = sv?.backends || {};
  const box = (name, text) => h("a", { href: `#/services/${name}`, cls: `node${active.has(name) ? " active" : ""}${by[name]?.status === "down" ? " down" : ""}` },
    h("b", {}, name), h("span", {}, text), by[name] && h("div", {}, by[name].status === "up" ? tag("good", "✓", `Up, ${by[name].latency_ms} ms`) : tag("critical", "✕", "Down")));
  const plain = (t, s, href) => h(href ? "a" : "div", { cls: "node", href }, h("b", {}, t), h("span", {}, s));
  return h("div", { cls: "map" },
    h("div", { "data-link": "HTTP" }, plain("GitHub webhook", b.GitHub === "Live" ? "Signed, live" : "Signed, simulated", "#/prs"), plain("This console", "Start a scan", "#/scans")),
    h("div", { "data-link": "A2A" }, h("div", { cls: `node${active.size ? " active" : ""}` }, h("b", {}, "orchestrator"), h("span", {}, "LangGraph workflow: retries, pause, resume"), sv && h("div", {}, tag("good", "✓", "Up")))),
    h("div", { "data-link": "MCP" }, box("scanner-agent", "Finds candidates"), box("validator-agent", "Rejects false positives"), box("report-agent", "Writes the report"), box("report-validator-agent", "Checks it against the code"), box("pr-gate-agent", "Approves or blocks")),
    h("div", { "data-link": "SDK" }, box("repo-mcp", "Clone, read, search"), box("analysis-mcp", "Semgrep, Bandit, Ruff and more"), box("github-mcp", "Checks and reviews")),
    h("div", {}, Object.entries(b).filter(([k]) => k !== "GitHub").map(([k, v]) => plain(k, v))));
}
const activeSet = (runs) => new Set(runs.filter(busy).flatMap((r) => Object.entries(r.stages).filter(([, s]) => s.status === "running").flatMap(([n]) => (STAGES.find((s) => s[0] === n) || []).slice(2))));
const repoCell = (r) => h("div", {}, h("a", { href: `#/scans/${r.scan_id}` }, r.pr ? `#${r.pr.number} ${r.pr.title}` : `${r.repository} at ${r.ref}`), h("div", { cls: "muted small" }, r.scan_id));
const runTable = (runs) => table(["Scan", "Status", "Decision", "Critical#", "Major#", "Other#", "Time#", "Started"], runs.map((r) => {
  const s = r.counts?.by_severity;
  return [repoCell(r), status(r.status), decision(r.decision), s?.critical, s?.major, s && s.minor + s.info, secs(r.duration), ago(r.created_at)];
}), "No scans yet. Start one to see the agents work.");
async function startScan(repo, ref, options = {}) {
  location.hash = `#/scans/${(await send("POST", "/scans", { repo, ref, options })).scan_id}`;
}

async function overview(live) {
  const map = h("div", {}, serviceMap()), runs = h("div", {}), note = h("div", {});
  let sv;
  fill(main, head("Overview", "Five agents and three MCP servers review code and decide whether a pull request may merge.",
    h("button", { cls: "primary", onclick: act(() => startScan("demo/seeded-repo", "main")) }, "Scan the demo repository"), h("a", { cls: "btn", href: "#/prs" }, "Open a demo pull request")),
  note, panel("Service map", map), panel("Recent scans", runs));
  async function tick() {
    clearTimeout(timer);
    const rows = await get("/scans?limit=8");
    if (!live()) return;
    fill(map, serviceMap(sv, activeSet(rows)));
    fill(runs, runTable(rows));
    clearTimeout(timer);
    timer = setTimeout(() => tick().catch(() => {}), rows.some(busy) ? 900 : 5000);
  }
  await tick();
  sv = await get("/services");
  if (!live()) return;
  if (sv.backends.Reasoning.startsWith("Offline")) fill(note, h("div", { cls: "notice" }, h("p", {}, h("b", {}, "Offline mode. "), "No Azure OpenAI endpoint is set, so findings come from the analysers and rules only. Set AOAI_ENDPOINT to add model review.")));
  await tick();
}

// -------------------------------------------------------------------- scans
async function scans(live) {
  const list = h("div", {}), sv = await get("/services");
  if (!live()) return;
  const check = (name, label, checked) => h("label", { cls: "check" }, h("input", { type: "checkbox", name, checked }), label);
  const form = h("form", { onsubmit: act(async (ev) => {
    const f = new FormData(ev.target);
    await startScan(f.get("repo").trim(), f.get("ref").trim() || "main", { use_llm: f.has("llm"), use_rag: f.has("rag"), validate: f.has("val"), prompt_version: f.get("prompt"), ...(f.has("fault") && { fault: "corrupt_report" }) });
  }) },
  h("div", { cls: "row end" },
    h("label", { cls: "grow" }, "Repository (owner/name)", h("input", { name: "repo", required: true, value: "demo/seeded-repo", list: "repos" }), h("datalist", { id: "repos" }, h("option", { value: "demo/seeded-repo" }), h("option", { value: "demo/holdout-repo" }))),
    h("label", {}, "Branch, tag or commit", h("input", { name: "ref", value: "main" })), h("label", {}, "Prompt version", h("select", { name: "prompt" }, h("option", {}, "v2"), h("option", {}, "v1"))), h("button", { cls: "primary" }, "Start scan")),
  h("div", { cls: "row", style: { "margin-top": "8px" } }, check("llm", "Model review", true), check("rag", "Knowledge retrieval", true), check("val", "Validate findings", true),
    sv.fault_injection && check("fault", "Corrupt the report on purpose (tests the retry loop)", false)));
  fill(main, head("Scans", "Scan a whole repository. Pull requests are scanned when GitHub sends a webhook."), panel("New scan", form), panel("All scans", list));
  async function tick() {
    const rows = await get("/scans?limit=100");
    if (!live()) return;
    fill(list, runTable(rows));
    timer = setTimeout(() => tick().catch(() => {}), rows.some(busy) ? 1200 : 6000);
  }
  await tick();
}

const pipeline = (r) => h("ol", { cls: "pipe" }, STAGES.filter((s) => s[0] !== "decide_pr" || r.mode === "pr").map(([id, label, svc]) => {
  const s = r.stages[id], st = s?.status || "waiting";
  const word = { waiting: busy(r) ? "Waiting" : "Not run", running: "Running", done: secs(s && s.ended - s.started), failed: "Failed", defects: "Defects found" }[st] || st;
  return h("li", { cls: st }, h("b", {}, label), h("span", {}, s?.count > 1 && st !== "running" ? `Ran ${s.count} times` : word), h("span", {}, svc));
}));

function finding(r, f, rejected) {
  const buttons = [["false_positive", "False positive"], ["accepted_risk", "Accept risk"], ["confirmed", "Confirm"]].map(([v, l]) => h("button", { cls: "sm", onclick: () => dialog(`${l}: ${f.title}`,
    v === "confirmed" ? "Recorded in memory for later scans." : "Later scans of this repository will leave this finding out. This needs the reviewer role.",
    h("label", {}, "Reason", h("textarea", { name: "reason", rows: 3, required: true, minlength: 5 })), "Save feedback",
    async (x) => { await send("POST", "/feedback", { scan_id: r.scan_id, finding_id: f.id, verdict: v, reason: x.reason }); toast("Feedback saved. It applies from the next scan."); }) }, l));
  return h("details", {}, h("summary", {}, sev(f.severity), h("span", {}, h("b", {}, f.title), h("br"), h("code", {}, `${f.file_path}:${f.start_line}`)), h("span", { cls: "muted small" }, [f.cwe, rejected ? "Rejected" : cap(f.status)].filter(Boolean).join(", "))),
    h("div", { cls: "body" }, h("pre", {}, f.evidence), h("p", {}, f.explanation), h("h3", {}, rejected ? "Why it was rejected" : "Why it was kept"), h("p", {}, f.justification || "–"),
      h("h3", {}, "Suggested fix"), h("p", {}, f.suggested_fix), h("p", { cls: "small muted" }, `Found by ${f.sources.join(", ")}. Confidence ${pct(f.confidence)}.${f.owasp ? ` OWASP ${f.owasp}.` : ""}`),
      f.citations?.length > 0 && h("p", { cls: "small" }, "Sources: ", f.citations.map((c, i) => [i ? "; " : "", link(c.url, `${c.source}, ${c.title}`)])), !rejected && h("div", { cls: "row" }, buttons)));
}
function findingsList(r, rows) {
  const out = h("div", {});
  const pick = (n, l, vals) => h("label", {}, l, h("select", { name: n, onchange: draw }, h("option", { value: "" }, "All"), vals.map((v) => h("option", { value: v }, cap(v)))));
  const form = h("form", { cls: "row", style: { "margin-bottom": "10px" }, onsubmit: (e) => e.preventDefault() }, pick("severity", "Severity", Object.keys(SEV)), pick("category", "Category", ["vulnerability", "bug", "error", "code_smell"]), pick("status", "History", ["new", "existing"]));
  function draw() {
    const f = Object.fromEntries(new FormData(form)), hit = rows.filter((x) => Object.entries(f).every(([k, v]) => !v || x[k] === v));
    fill(out, hit.length ? hit.map((x) => finding(r, x)) : h("p", { cls: "empty" }, rows.length ? "Nothing matches these filters." : "No findings in the scanned files."));
  }
  draw();
  return [rows.length > 0 && form, out];
}

const KIND = { node: ["--c0", "Workflow step"], agent: ["--c0", "Workflow step"], a2a: ["--c1", "Agent call (A2A)"], mcp: ["--c2", "Tool call (MCP)"], rag: ["--c3", "Model or knowledge"], llm: ["--c3", "Model or knowledge"] };
const end = (s) => s.start + s.duration_ms / 1000;
function traceView(spans) {
  if (!spans.length) return h("p", { cls: "empty" }, "The trace is saved when the scan finishes.");
  const kids = {}, ids = new Set(spans.map((s) => s.id)), rows = [];
  const t0 = Math.min(...spans.map((s) => s.start)), span = Math.max(0.001, Math.max(...spans.map(end)) - t0);
  for (const s of spans) (kids[ids.has(s.parent) ? s.parent : ""] ??= []).push(s);
  (function walk(id, depth) {
    const groups = new Map();
    for (const s of (kids[id] || []).sort((a, b) => a.start - b.start)) {
      const k = `${s.name}|${s.target}|${s.status}`;
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(s);
    }
    for (const g of groups.values()) {
      if (g.length > 3 && g.every((s) => !kids[s.id])) rows.push([{ ...g[0], name: `${g[0].name} × ${g.length}`, duration_ms: (Math.max(...g.map(end)) - g[0].start) * 1000 }, depth]);
      else for (const s of g) { rows.push([s, depth]); walk(s.id, depth + 1); }
    }
  })("", 0);
  return [h("div", { cls: "legend" }, [...new Map(Object.values(KIND).map(([c, l]) => [l, c]))].map(([l, c]) => h("span", {}, h("i", { style: { "--c": `var(${c})` } }), l))),
    h("div", { cls: "trace" }, rows.map(([s, d]) => {
      const bad = s.status !== "ok", ms = s.duration_ms >= 1000 ? `${(s.duration_ms / 1000).toFixed(1)} s` : `${Math.round(s.duration_ms)} ms`;
      return h("div", { tip: `${s.name}\n${s.service}${s.target ? ` → ${s.target}` : ""}\n${ms}${s.attempt > 1 ? `\nattempt ${s.attempt}` : ""}${bad ? `\n${s.error}` : ""}` },
        h("span", { cls: "nm", style: { "--d": d } }, bad && [tag("critical", "✕", "Failed"), " "], s.name, s.target && !s.name.startsWith(s.target) && h("span", { cls: "muted" }, ` ${s.target}`)),
        h("span", { cls: "lane" }, h("i", { style: { left: `${Math.min(99.5, ((s.start - t0) / span) * 100)}%`, width: `${s.duration_ms / 10 / span}%`, "--c": `var(${bad ? "--critical" : KIND[s.kind]?.[0] || "--c0"})` } })), h("span", { cls: "num" }, ms));
    }))];
}
async function openReport(id, fmt) {
  const w = fmt === "json" ? null : window.open("", "_blank");
  try {
    const url = URL.createObjectURL(await (await req(`/scans/${id}/report.${fmt}`)).blob());
    if (w) w.location = url; else h("a", { href: url, download: `codeguardian-${id}.${fmt}` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { w?.close(); throw e; }
}
const override = (r, after) => dialog("Override the block", `Pull request #${r.pr.number} will be approved. Your name, reason and the time are recorded.`,
  h("label", {}, "Reason", h("textarea", { name: "reason", rows: 3, required: true, minlength: 10 })), "Approve anyway",
  async (f) => { await send("POST", `/scans/${r.scan_id}/override`, { reason: f.reason }); after(); });

async function scan(live, id, tab = "findings") {
  let r = await get(`/scans/${id}`);
  if (!live()) return;
  const top = h("div", {}), body = h("div", {});
  const tokens = () => ((r.usage?.input_tokens || 0) + (r.usage?.output_tokens || 0)).toLocaleString();
  const drawTop = () => fill(top,
    head(r.pr ? `#${r.pr.number} ${r.pr.title}` : r.repository, `${r.repository} at ${r.ref}${r.commit ? `, commit ${r.commit.slice(0, 8)}` : ""}. ${r.scan_id}`,
      r.report_path && ["html", "pdf", "json"].map((f) => h("button", { onclick: act(() => openReport(id, f)) }, f === "json" ? "Download JSON" : `Open ${f.toUpperCase()}`)),
      !busy(r) && h("button", { onclick: act(async () => { location.hash = `#/scans/${(await send("POST", `/scans/${id}/rerun`)).scan_id}`; }) }, "Run again")),
    panel(null, pipeline(r)),
    r.errors?.length > 0 && h("div", { cls: "notice bad" }, h("p", {}, h("b", {}, r.mode === "pr" ? "The scan failed, so the merge is blocked. " : "The scan failed, so no report was published. "), r.errors.join("; "))),
    r.warnings?.length > 0 && h("div", { cls: "notice" }, h("p", {}, r.warnings.join("; "))),
    !busy(r) && panel(null, h("div", { cls: "row", style: { gap: "8px 28px", "margin-bottom": "14px" } }, status(r.status), r.mode === "pr" && decision(r.decision)),
      stats([r.counts && ["Findings", r.counts.total, `${r.counts.by_severity.critical} critical, ${r.counts.by_severity.major} major`], r.counts && ["Rejected", r.counts.rejected, `of ${r.counts.candidates} candidates`],
        ["Time", secs(r.duration)], ["Tokens", tokens(), r.cost != null ? `$${r.cost}` : r.llm ? null : "offline mode"]])),
    r.gate && panel("Gate result", r.decision === "approve_override" && h("div", { cls: "notice" }, h("p", {}, "A reviewer overrode this result. The reason is on the ", h("a", { href: "#/memory" }, "Memory page"), ".")), md(r.gate.summary), r.status === "awaiting_override" && h("button", { onclick: () => override(r, () => scan(live, id, tab)) }, "Override the block")));
  fill(main, top, body);
  drawTop();
  while (busy(r)) {
    await new Promise((ok) => { setTimeout(ok, 700); });
    if (!live()) return;
    r = await get(`/scans/${id}`).catch(() => r);
    if (!live()) return;
    drawTop();
  }
  const rep = r.report_path ? await get(`/scans/${id}/report.json`) : null;
  const tabs = [["findings", `Findings (${rep?.findings.length ?? 0})`], ["rejected", `Rejected (${r.rejected?.length || 0})`], ["checks", "Report checks"], ["trace", "Trace"]];
  const content = {
    findings: () => (rep ? findingsList(r, rep.findings) : h("p", { cls: "empty" }, "No report was published for this scan.")),
    rejected: () => (r.rejected?.length ? r.rejected.map((f) => finding(r, f, true)) : h("p", { cls: "empty" }, "The validator rejected nothing.")),
    checks: () => (rep ? [h("p", {}, `The report was ${rep.validation.status} on attempt ${rep.validation.attempts}.`), table(["Check", "Result"], rep.validation.checks.map((c) => [cap(c.name), cap(c.result)])), h("h2", { style: { "margin-top": "20px" } }, "Scope"),
      h("dl", {}, h("dt", {}, "Analysers"), h("dd", {}, Object.entries(rep.scope.tools).map((t) => t.join(" ")).join(", ")), h("dt", {}, "Model"), h("dd", {}, rep.meta.model), h("dt", {}, "Files scanned"), h("dd", {}, rep.scope.files_scanned.length),
        h("dt", {}, "Compared with last scan"), h("dd", {}, `${rep.overview.new} new, ${rep.overview.existing} existing, ${rep.overview.fixed} fixed, ${rep.suppressed.length} suppressed`))]
      : h("p", { cls: "empty" }, "No report passed its checks for this scan.")),
    trace: async () => traceView((await get(`/scans/${id}/trace`)).spans),
  };
  const sel = content[tab] ? tab : "findings", inner = await content[sel]();
  if (live()) fill(body, h("div", { cls: "tabs" }, tabs.map(([k, l]) => h("a", { href: `#/scans/${id}/${k}`, "aria-current": k === sel && "page" }, l))), panel(null, inner));
}

// ------------------------------------------------------------ pull requests
async function prs(live) {
  const list = panel(null, h("p", { cls: "empty" }, "Loading pull requests…")), open = (n) => send("POST", `/demo/prs/${n}/open`);
  let opened = [];
  fill(main, head("Pull requests", "Each button sends a signed pull_request webhook, as GitHub would. The result is a check run and a review on the simulated repository.",
    h("button", { onclick: act(async () => { for (const n of opened) await open(n); toast(`${opened.length} webhooks sent.`); await refresh(); }) }, "Open all")), list);
  async function diff(p) {
    const r = await send("POST", "/playground/tool", { server: "github-mcp", tool: "get_pr_diff", args: { repo: "demo/seeded-repo", number: p.number } });
    const text = typeof r.result === "string" ? r.result : r.result.diff || JSON.stringify(r.result, null, 2);
    fill($("#dialog"), h("h2", {}, `#${p.number} ${p.title}`), h("pre", { cls: "diff" }, text.split("\n").map((l) => h("span", { cls: /^\+(?!\+\+)/.test(l) ? "add" : /^-(?!--)/.test(l) ? "del" : null }, `${l}\n`))), h("button", { onclick: () => $("#dialog").close() }, "Close"));
    $("#dialog").showModal();
  }
  async function refresh() {
    clearTimeout(timer);
    const rows = await get("/demo/prs");
    if (!live()) return;
    opened = rows.map((p) => p.number);
    fill(list, rows.length ? rows.map((p) => {
      const run = p.run, going = run && busy(run), review = p.reviews.at(-1);
      return h("div", { cls: "pr" }, h("b", { cls: "num" }, `#${p.number}`), h("div", {}, h("b", {}, p.title), h("div", { cls: "muted small" }, `${p.why}. Expected: ${cap(p.expected).toLowerCase()}.`),
        p.check?.status === "completed" && h("div", { cls: "small" }, `Check run: ${p.check.conclusion}. `, review && `Review: ${cap(review.event.toLowerCase())}.`)),
      h("div", {}, !run ? h("span", { cls: "muted" }, "Not opened") : going ? tag("busy", "…", STAGES.find((s) => s[0] === run.stage)?.[1] || "Queued") : decision(run.decision), run && !going && h("div", { cls: "muted small" }, secs(run.duration))),
      h("div", { cls: "row" }, h("button", { cls: "sm", onclick: act(() => diff(p)) }, "Diff"), run && h("a", { cls: "btn sm", href: `#/scans/${run.scan_id}` }, "Details"), h("button", { cls: "sm primary", disabled: going, onclick: act(async () => { await open(p.number); await refresh(); }) }, run ? "Send again" : "Open")));
    }) : h("p", { cls: "empty" }, "Demo pull requests are turned off on this server. Pull requests from GitHub appear under Scans."));
    clearTimeout(timer);
    timer = setTimeout(() => refresh().catch(() => {}), rows.some((p) => p.run && busy(p.run)) ? 1200 : 8000);
  }
  await refresh();
}

// ----------------------------------------------------------------- services
const READABLE = { "repo-mcp": ["clone_repo", "list_files", "read_file", "search_code", "get_file_hash"], "github-mcp": ["list_demo_prs", "get_pr_files", "get_pr_diff"] };
const SAMPLE = { repo: "demo/seeded-repo", path: "shop/db/users.py", query: "execute", files: "shop/db/users.py, shop/config.py", number: 1 };
let workspace = "";

function playground(sv) {
  const all = sv.services.filter((s) => s.kind === "mcp" && s.tools).flatMap((s) => s.tools.filter((t) => !READABLE[s.name] || READABLE[s.name].includes(t.name)).map((t) => ({ ...t, server: s.name })));
  if (!all.length) return null;
  const args = h("div", { cls: "row end" }), out = h("div", { style: { "margin-top": "14px" } }), about = h("p", { cls: "muted" });
  const props = (t) => Object.entries(t.schema.properties || {}), needsWs = (t, n) => n === "repo" && t.server !== "github-mcp" && t.name !== "clone_repo";
  const pick = h("select", { onchange: choose }, all.map((t, i) => h("option", { value: i }, `${t.server}: ${t.name}`)));
  function choose() {
    const t = all[pick.value];
    about.textContent = t.description;
    fill(args, props(t).map(([n, p]) => h("label", { cls: "grow" }, needsWs(t, n) ? "repo (workspace id from clone_repo)" : n, h("input", { name: n, value: needsWs(t, n) ? workspace : p.default ?? SAMPLE[n] ?? "" }))));
  }
  const run = act(async (ev) => {
    const t = all[pick.value], f = new FormData(ev.target), a = {};
    for (const [n, p] of props(t)) {
      const v = f.get(n).trim();
      a[n] = p.type === "integer" ? +v : p.type === "array" ? v.split(",").map((x) => x.trim()).filter(Boolean) : v;
      if (needsWs(t, n) && !v) throw new Error("Run clone_repo first to get a workspace id.");
    }
    const r = await send("POST", "/playground/tool", { server: t.server, tool: t.name, args: a });
    if (t.name === "clone_repo") { workspace = r.result.repo || r.result.workspace; toast(`Workspace ${workspace} is ready for the other tools.`); }
    fill(out, h("p", { cls: "muted small" }, `${t.name} answered in ${r.ms} ms`), h("pre", {}, typeof r.result === "string" ? r.result : JSON.stringify(r.result, null, 2)));
  });
  choose();
  return panel("Call an MCP tool", h("form", { onsubmit: run }, h("div", { cls: "row end", style: { "margin-bottom": "10px" } }, h("label", { cls: "grow" }, "Tool", pick), h("button", { cls: "primary" }, "Call tool")), about, args), out);
}
async function services(live, focus) {
  fill(main, head("Services"), h("p", { cls: "muted" }, "Checking every service…"));
  const sv = await get("/services");
  if (!live()) return;
  const state = (s) => (s.status === "up" ? tag("good", "✓", `Up, ${s.latency_ms} ms`) : tag("critical", "✕", "Down"));
  fill(main, head("Services", "Live status, read from each agent card and MCP server.", h("button", { onclick: () => route() }, "Check again")),
    playground(sv),
    h("div", { cls: "cols" }, sv.services.map((s) => h("section", { cls: "panel", id: `svc-${s.name}` }, h("div", { cls: "row", style: { "justify-content": "space-between" } }, h("h2", { style: { margin: 0 } }, s.name), state(s)),
      h("p", { cls: "muted" }, s.error || s.description || `${s.tools?.length || 0} tools over streamable HTTP`),
      table([s.kind === "mcp" ? "Tool" : "Skill", "What it does"], (s.skills || s.tools || []).map((k) => [h("code", {}, k.name), k.description]), "Nothing to show while the service is down.")))),
    panel("Backends in use", h("dl", {}, Object.entries(sv.backends).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]))));
  if (focus) document.getElementById(`svc-${focus}`)?.scrollIntoView();
}

// ---------------------------------------------------------------- knowledge
async function knowledge(live) {
  const out = h("div", {});
  async function run(f) {
    const rows = await get(`/knowledge?${new URLSearchParams(f)}`);
    if (live()) fill(out, rows.map((r, i) => panel(`${i + 1}. ${r.title}`, h("p", {}, r.content.replace(r.title, "").trim()), h("p", { cls: "small muted" }, link(r.url, r.source), `. ${[r.cwe_id, r.owasp_id].filter(Boolean).join(", ")}. Score ${(+r.score).toFixed(3)}`))));
  }
  const form = h("form", { cls: "row end", onsubmit: act((e) => run(new FormData(e.target))) }, h("label", { cls: "grow" }, "Question", h("input", { name: "q", required: true, value: "How should SQL queries be built safely in Python?" })),
    h("label", {}, "Language", h("select", { name: "language" }, h("option", { value: "python" }, "Python"), h("option", { value: "javascript" }, "JavaScript"))), h("button", { cls: "primary" }, "Search"));
  fill(main, head("Knowledge", "The secure-coding sources that the agents cite. This is the same retrieval call the scanner uses."), panel(null, form), out);
  await run(new FormData(form));
}

// ------------------------------------------------------------------- memory
async function memory(live) {
  const runs = await get("/scans?limit=200"), repos = [...new Set(["demo/seeded-repo", ...runs.map((r) => r.repository)])], out = h("div", {});
  if (!live()) return;
  const pick = h("select", { onchange: () => draw().catch((e) => toast(e.message)) }, repos.map((r) => h("option", {}, r)));
  fill(main, head("Memory", "What CodeGuardian remembers about a repository between scans.", h("label", {}, "Repository", pick)), out);
  async function draw() {
    const repo = pick.value, q = `repository=${encodeURIComponent(repo)}`, order = Object.keys(SEV);
    const [hist, fb, ov] = await Promise.all([get(`/history?${q}`), get(`/feedback?${q}`), get("/overrides")]);
    if (!live()) return;
    fill(out, panel("Feedback", table(["Finding", "Verdict", "Reason", "By", ""], fb.map((f) => [f.finding?.title || f.title || f.fingerprint, cap(f.verdict), f.reason, f.user, h("button", { cls: "sm", onclick: act(async () => { await send("DELETE", `/feedback/${f.fingerprint}?${q}`); await draw(); }) }, "Remove")]), "No feedback yet. Mark a finding as a false positive and the next scan leaves it out.")),
      panel("Overrides", table(["Pull request", "By", "Reason", "When"], ov.filter((o) => o.repository === repo).map((o) => [h("a", { href: `#/scans/${o.scan_id}` }, `#${o.pr}`), o.user, o.reason, o.at_text]), "No blocked pull request has been overridden.")),
      panel(`Known findings (${hist.length})`, table(["Severity", "Finding", "Location", "State", "First seen", "Last seen"], hist.sort((a, b) => order.indexOf(a.finding.severity) - order.indexOf(b.finding.severity)).map((x) => [sev(x.finding.severity), x.finding.title, h("code", {}, `${x.finding.file_path}:${x.finding.start_line}`), cap(x.state), ago(x.first_seen), ago(x.last_seen)]), "This repository has no scan history.")));
  }
  await draw();
}

// ------------------------------------------------------------------ metrics
async function metrics(live) {
  const m = await get("/metrics");
  if (!live()) return;
  const C = { critical: "var(--critical)", major: "var(--serious)", minor: "var(--warning)", info: "var(--info)" };
  const day = (d) => new Date(`${d}T00:00Z`).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
  const at = (d) => (d ? new Date(d.at * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "");
  fill(main, head("Metrics", "Finished scans only. In Azure the same measures also go to Application Insights.",
    /^https?:/.test(m.grafana) && h("a", { cls: "btn", href: m.grafana, target: "_blank", rel: "noopener" }, "Open Grafana")),
    m.scans ? [panel(null, stats([["Scans", m.scans, `${m.failed} failed`], ["Pull requests", m.pr_scans], ["Average scan", secs(m.avg_duration)], ["Average PR gate", secs(m.avg_pr_duration)], ["PRs blocked", pct(m.block_rate)], ["Candidates rejected", pct(m.rejection_rate)],
      ["Tokens per AI scan", m.avg_tokens == null ? "–" : Math.round(m.avg_tokens).toLocaleString()], ["Cost per scan", m.avg_cost == null ? "–" : `$${m.avg_cost}`, m.avg_cost == null && "token prices not set"]])),
    h("div", { cls: "cols" }, panel("Findings by severity", hbars(Object.entries(m.by_severity).map(([k, v]) => [sev(k), v, C[k], `${v} ${k} findings across all scans`]))),
      panel("Pull request decisions", Object.keys(m.decisions).length ? hbars(Object.entries(m.decisions).map(([k, v]) => [DECISION[k]?.[2] || k, v, "var(--c1)", `${DECISION[k]?.[2] || k}: ${v} pull request scans`])) : h("p", { cls: "empty" }, "No pull requests scanned yet."))),
    h("div", { cls: "cols" }, panel("Scans per day", columns(m.per_day.map(([d, n]) => [n, `${day(d)}: ${n} scans`]), "scans", day(m.per_day[0][0]), m.per_day.length > 1 ? day(m.per_day.at(-1)[0]) : "")),
      panel(`Scan time, last ${m.durations.length} scans`, columns(m.durations.map((d) => [d.duration, `${d.scan_id}\n${d.mode === "pr" ? "Pull request" : "Full scan"}: ${d.duration} s`]), "s", at(m.durations[0]), at(m.durations.at(-1))))),
    panel("Scan times", table(["Scan", "Type", "Time#"], m.durations.slice().reverse().map((d) => [h("a", { href: `#/scans/${d.scan_id}` }, d.scan_id), d.mode === "pr" ? "Pull request" : "Full scan", secs(d.duration)])))]
      : h("p", { cls: "empty" }, "No finished scans yet."));
}

// --------------------------------------------------------------- evaluation
async function evaluation(live) {
  const e = await get("/evaluation");
  if (!live()) return;
  if (!e.criteria) { fill(main, head("Evaluation"), h("p", { cls: "empty" }, "No results yet. Run: python -m evaluation.evaluate")); return; }
  const val = (c) => (c.value <= 1 && c.target.includes("%") ? pct(c.value) : / s$/.test(c.target) ? secs(c.value) : c.value);
  const score = (n, s) => [n, s.labelled, s.reported, pct(s.precision), pct(s.recall), pct(s.vulnerability_recall), s.f1];
  fill(main, head("Evaluation", `Measured ${e.generated} against labelled repositories. ${e.reasoning}.`),
    e.offline && h("div", { cls: "notice" }, h("p", {}, h("b", {}, "Read these with care. "), "They measure the analysers and rules without a model. The rules and the seeded repository were written together, and the hold-out set was used once to fix a validator bug, so expect lower numbers on unfamiliar code.")),
    panel("Acceptance criteria", table(["Criterion", "Target", "Measured#", "Result"], e.criteria.map((c) => [c.name, c.target, val(c), c.met ? tag("good", "✓", "Met") : tag("critical", "✕", "Not met")]))),
    panel("Accuracy", table(["Repository", "Labelled#", "Reported#", "Precision#", "Recall#", "Vulnerability recall#", "F1#"], [score("Seeded", e.seeded), e.holdout && score("Hold-out", e.holdout)].filter(Boolean)),
      h("h3", { style: { "margin-top": "14px" } }, "Missed"), h("ul", {}, [...e.seeded.missed, ...(e.holdout?.missed || [])].map((x) => h("li", {}, x)))),
    e.experiments?.length > 0 && panel("Configuration comparison", table(["Configuration", "Reported#", "False#", "Precision#", "Recall#", "Tokens#", "Time#"], e.experiments.map((x) => [x.name, x.reported, x.false_count, pct(x.precision), pct(x.recall), x.tokens.toLocaleString(), secs(x.seconds)]))),
    panel("Test pull requests", table(["Pull request", "Expected", "Decision", "Correct", "Time#"], e.prs.cases.map((c) => [`#${c.number} ${c.title}`, cap(c.expected), decision(c.actual), c.correct ? "Yes" : "No", secs(c.seconds)]))),
    panel("Retrieval", h("p", {}, `With the ${e.rag.engine}, the right source was in the top 5 for ${e.rag.hit_at_5} of ${e.rag.queries.length} questions.`), table(["Question", "Expected", "First result", "Rank#"], e.rag.queries.map((q) => [q.q, q.cwe, q.top, q.rank]))));
}

// ------------------------------------------------------------------- router
const PAGES = [["", "Overview", overview], ["scans", "Scans", scans], ["prs", "Pull requests", prs], ["services", "Services", services], ["knowledge", "Knowledge", knowledge], ["memory", "Memory", memory], ["metrics", "Metrics", metrics], ["evaluation", "Evaluation", evaluation]];
let last = "";
async function route() {
  clearTimeout(timer);
  const mine = ++page, live = () => mine === page, [name = "", id, tab] = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  const p = PAGES.find((x) => x[0] === name) || PAGES[0], sameScan = id && last === `${name}/${id}`;
  last = `${name}/${id}`;
  fill($("#nav"), PAGES.map(([k, l]) => h("a", { href: `#/${k}`, "aria-current": k === p[0] && "page" }, l)));
  document.title = `${p[1]} | CodeGuardian AI`;
  if (!sameScan) { fill(main, h("p", { cls: "muted" }, "Loading…")); scrollTo(0, 0); }
  try { await (name === "scans" && id ? scan(live, id, tab) : p[2](live, id)); } catch (e) {
    if (live()) fill(main, head(p[1]), h("div", { cls: "notice bad" }, h("p", {}, e.message), h("button", { onclick: () => route() }, "Try again")));
  }
}
const theme = (t) => { document.documentElement.dataset.theme = t; };
theme(localStorage.getItem("cg-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
$("#theme").addEventListener("click", () => { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; theme(t); localStorage.setItem("cg-theme", t); });
$("#key").addEventListener("click", askKey);
addEventListener("hashchange", route);
route();
