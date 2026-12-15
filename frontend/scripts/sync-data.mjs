// Copies the latest recorded results into the dashboard so it can run without the API
// ("snapshot mode"). Run after `python -m evaluation.evaluate` or `run_offline`:
//   npm run sync-data
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..", "..");
const ev = path.join(root, "evaluation");
const out = path.resolve(here, "..", "src", "data", "snapshot.json");
const pub = path.resolve(here, "..", "public");

function parseCsv(text) {
  const rows = [];
  let row = [], field = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((v) => v !== "")) rows.push(row);
      row = [];
    } else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  const [head, ...body] = rows;
  return body.map((r) => Object.fromEntries(head.map((h, i) => [h, r[i] ?? ""])));
}

const readCsv = (p) => (fs.existsSync(p) ? parseCsv(fs.readFileSync(p, "utf8")) : []);
const readJson = (p) => (fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null);

const sheet = readCsv(path.join(ev, "results", "evaluation_sheet.csv"));
const latest = sheet[sheet.length - 1];
const raw = latest ? readJson(path.join(ev, "results", "raw", `${latest.scan_id}.json`)) : null;

const snapshot = {
  generated_at: new Date().toISOString(),
  evaluation: {
    sheet,
    score: raw?.score ?? null,
    ground_truth: readCsv(path.join(ev, "ground_truth.csv")),
  },
  retrieval: readCsv(path.join(ev, "results", "retrieval_eval.csv")),
  pr_offline: readJson(path.join(ev, "results", "pr_gate_offline.json")) ?? [],
  pr_live: readCsv(path.join(ev, "results", "pr_gate_results.csv")),
  sample_report: readJson(path.join(ev, "sample_reports", "report.json")),
};

fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(snapshot, null, 1));
fs.mkdirSync(path.join(pub, "sample"), { recursive: true });
for (const f of ["report.html", "report.pdf", "report.json"]) {
  const src = path.join(ev, "sample_reports", f);
  if (fs.existsSync(src)) fs.copyFileSync(src, path.join(pub, "sample", f));
}
fs.copyFileSync(path.join(root, "docs", "architecture.svg"), path.join(pub, "architecture.svg"));
console.log(`snapshot written: ${path.relative(root, out)} (${sheet.length} evaluation rows, ${snapshot.pr_offline.length} PR scenarios)`);
