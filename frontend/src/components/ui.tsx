import { Fragment, type ReactNode } from "react";
import type { Decision, Severity, TrailStep } from "../types";

export const SEVERITIES: Severity[] = ["critical", "major", "minor", "info"];

export function Card({ title, actions, children, className = "" }: { title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-head">
          {title && <h3>{title}</h3>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Sev({ s }: { s: string }) {
  return <span className={`sev sev-${s}`}>{s}</span>;
}

export function Badge({ children, tone = "neutral", title }: { children: ReactNode; tone?: string; title?: string }) {
  return <span className={`badge badge-${tone}`} title={title}>{children}</span>;
}

const DECISION_TONE: Record<string, string> = { BLOCK: "bad", APPROVE: "good", APPROVE_WITH_WARNINGS: "warn", APPROVE_OVERRIDE: "violet" };
const DECISION_LABEL: Record<string, string> = { BLOCK: "Block", APPROVE: "Approve", APPROVE_WITH_WARNINGS: "Approve · warnings", APPROVE_OVERRIDE: "Approved by override" };

export function DecisionBadge({ d }: { d?: Decision | string | null }) {
  if (!d) return <Badge>—</Badge>;
  return <Badge tone={DECISION_TONE[d] ?? "neutral"}>{DECISION_LABEL[d] ?? d}</Badge>;
}

const STATUS_TONE: Record<string, string> = {
  completed: "good", running: "info", queued: "info", failed: "bad", awaiting_review: "warn", overridden: "violet", blocked: "bad",
};

export function StatusBadge({ s }: { s?: string }) {
  return <Badge tone={STATUS_TONE[s ?? ""] ?? "neutral"}>{(s ?? "unknown").replace(/_/g, " ")}</Badge>;
}

export function Dot({ ok, pulse }: { ok: boolean | null; pulse?: boolean }) {
  return <span className={`dot ${ok === null ? "dot-idle" : ok ? "dot-ok" : "dot-bad"} ${pulse ? "pulse" : ""}`} />;
}

export function Stat({ label, value, sub, tone }: { label: string; value: ReactNode; sub?: ReactNode; tone?: string }) {
  return (
    <div className={`stat ${tone ? "stat-" + tone : ""}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </div>
  );
}

export function Meter({ value, target, label, format = (v: number) => v.toFixed(2) }: { value: number | null; target: number; label: string; format?: (v: number) => string }) {
  const pct = value === null ? 0 : Math.min(100, Math.max(0, value * 100));
  const ok = value !== null && value >= target;
  return (
    <div className="meter">
      <div className="meter-row">
        <span>{label}</span>
        <strong className={value === null ? "muted" : ok ? "good-text" : "bad-text"}>{value === null ? "not run" : format(value)}</strong>
      </div>
      <div className="meter-track">
        <div className={`meter-fill ${ok ? "ok" : "low"}`} style={{ width: `${pct}%` }} />
        <div className="meter-target" style={{ left: `${target * 100}%` }} title={`target ${format(target)}`} />
      </div>
      <div className="meter-foot">target ≥ {format(target)}</div>
    </div>
  );
}

export function SeverityBar({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] ?? 0), 0);
  return (
    <div>
      <div className="sevbar">
        {total === 0 ? <div className="sevbar-empty">no findings</div> : SEVERITIES.map((s) =>
          counts[s] ? <div key={s} className={`sevbar-seg bg-${s}`} style={{ flex: counts[s] }} title={`${s}: ${counts[s]}`} /> : null)}
      </div>
      <div className="sevbar-legend">
        {SEVERITIES.map((s) => (
          <span key={s}><i className={`bg-${s}`} />{s} <b>{counts[s] ?? 0}</b></span>
        ))}
      </div>
    </div>
  );
}

export function Code({ code, start = 1, highlight }: { code: string; start?: number; highlight?: [number, number] }) {
  const lines = code.replace(/\n$/, "").split("\n");
  return (
    <pre className="code">
      {lines.map((l, i) => {
        const n = start + i;
        const hot = highlight && n >= highlight[0] && n <= highlight[1];
        return (
          <div key={i} className={`code-line ${hot ? "hot" : ""}`}>
            <span className="ln">{n}</span>
            <span>{l || " "}</span>
          </div>
        );
      })}
    </pre>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "bad" | "good"; children: ReactNode }) {
  return <div className={`notice notice-${tone}`}>{children}</div>;
}

export function Spinner() {
  return <span className="spinner" aria-label="loading" />;
}

export const NODE_LABEL: Record<string, string> = {
  prepare_repo: "Prepare repo", scan: "Scan (fan-out)", validate_findings: "Validate findings", build_report: "Build report",
  validate_report: "Validate report", decide_pr: "Gate decision", publish: "Publish", human_review: "Human review", fail: "Fail closed",
};

export function Pipeline({ mode, trail, step, status }: { mode?: string; trail?: TrailStep[] | string[]; step?: string; status?: string }) {
  const nodes = trail?.map((t) => (typeof t === "string" ? t : t.node)) ?? [];
  const base = mode === "pr"
    ? ["prepare_repo", "scan", "validate_findings", "build_report", "validate_report", "decide_pr", "publish", "human_review"]
    : ["prepare_repo", "scan", "validate_findings", "build_report", "validate_report", "publish"];
  const order = nodes.includes("fail") ? [...base.filter((n) => nodes.includes(n)), "fail"] : base;
  const running = status === "running" || status === "queued";
  const counts = nodes.reduce<Record<string, number>>((a, n) => ({ ...a, [n]: (a[n] ?? 0) + 1 }), {});
  return (
    <div className="pipeline">
      {order.map((n, i) => {
        const visited = nodes.includes(n);
        const active = running && step === n;
        const skipped = !running && !visited && nodes.length > 0;
        const cls = n === "fail" ? "fail" : active ? "active" : visited ? "done" : skipped ? "skipped" : "pending";
        return (
          <Fragment key={n}>
            {i > 0 && <span className={`pipe-arrow ${visited ? "lit" : ""}`}>→</span>}
            <span className={`pipe-node ${cls}`} title={skipped ? "not needed for this run" : ""}>
              {NODE_LABEL[n] ?? n}
              {counts[n] > 1 && n !== "scan" && <sup className="retry">×{counts[n]}</sup>}
            </span>
          </Fragment>
        );
      })}
    </div>
  );
}

export function Markdown({ text }: { text: string }) {
  // Tiny renderer for the PR review bodies (headings, lists, tables, bold, code).
  const inline = (s: string) =>
    s.split(/(\*\*[^*]+\*\*|`[^`]+`)/g).map((p, i) =>
      p.startsWith("**") ? <strong key={i}>{p.slice(2, -2)}</strong> : p.startsWith("`") ? <code key={i}>{p.slice(1, -1)}</code> : p.replace(/^_|_$/g, ""));
  const out: ReactNode[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/^<\/?details>$/.test(l.trim())) continue;
    const summary = l.trim().match(/^(?:<details>)?<summary>(.*)<\/summary>$/);
    if (summary) { out.push(<h5 key={i}>{summary[1]}</h5>); continue; }
    if (l.startsWith("|")) {
      const rows: string[][] = [];
      while (i < lines.length && lines[i].startsWith("|")) {
        if (!/^\|[-| ]+\|$/.test(lines[i])) rows.push(lines[i].split("|").slice(1, -1).map((c) => c.trim()));
        i++;
      }
      i--;
      out.push(
        <table key={i} className="md-table"><tbody>{rows.map((r, j) => <tr key={j}>{r.map((c, k) => j === 0 ? <th key={k}>{inline(c)}</th> : <td key={k}>{inline(c)}</td>)}</tr>)}</tbody></table>);
    } else if (l.startsWith("## ")) out.push(<h4 key={i}>{inline(l.slice(3))}</h4>);
    else if (l.startsWith("### ")) out.push(<h5 key={i}>{inline(l.slice(4))}</h5>);
    else if (l.startsWith("- ")) out.push(<div key={i} className="md-li">• {inline(l.slice(2))}</div>);
    else if (l.trim()) out.push(<p key={i}>{inline(l)}</p>);
  }
  return <div className="md">{out}</div>;
}

export const pct = (v: number) => `${Math.round(v * 1000) / 10}%`;

export function fmtTime(s?: string) {
  if (!s) return "—";
  const d = new Date(s.endsWith("Z") || s.includes("+") ? s : s + "Z");
  return isNaN(d.getTime()) ? s : d.toLocaleString();
}
