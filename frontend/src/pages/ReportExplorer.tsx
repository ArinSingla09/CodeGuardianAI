import { useEffect, useMemo, useState } from "react";
import { Badge, Card, Code, DecisionBadge, Empty, Notice, SEVERITIES, Sev, SeverityBar, Spinner, Stat } from "../components/ui";
import { useStore } from "../store";
import type { Finding, Report, Run } from "../types";

const SAMPLE = "__sample__";
const CATEGORY_LABEL: Record<string, string> = { vulnerability: "Vulnerability", bug: "Bug", code_smell: "Code smell", error: "Error" };
const RISK_TONE: Record<string, string> = { Critical: "bad", High: "bad", Medium: "warn", Low: "good", None: "good" };

function cweUrl(cwe?: string | null) {
  const n = cwe?.match(/CWE-(\d+)/)?.[1];
  return n ? `https://cwe.mitre.org/data/definitions/${n}.html` : null;
}

export default function ReportExplorer({ scanId }: { scanId?: string }) {
  const { api, mode, snapshot, go } = useStore();
  const [runs, setRuns] = useState<Run[]>([]);
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const selected = scanId ?? SAMPLE;

  useEffect(() => {
    if (mode !== "live") return;
    api.scans(50).then((r) => setRuns(r.filter((x) => x.report_token))).catch(() => setRuns([]));
  }, [api, mode]);

  useEffect(() => {
    setError("");
    if (selected === SAMPLE || mode !== "live") {
      setReport(snapshot.sample_report);
      return;
    }
    setLoading(true);
    api.report(selected).then(setReport).catch((e) => { setError((e as Error).message); setReport(null); }).finally(() => setLoading(false));
  }, [selected, api, mode, snapshot]);

  const download = async (fmt: "html" | "pdf" | "json") => {
    if (selected === SAMPLE || mode !== "live") {
      window.open(`${import.meta.env.BASE_URL}sample/report.${fmt}`, "_blank");
      return;
    }
    try { window.open(await api.reportLink(selected, fmt), "_blank"); } catch (e) { setError((e as Error).message); }
  };

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h2>Report explorer</h2>
          <p className="muted">The validated report (section 7 structure) as interactive data. Every finding carries evidence that was re-read from the file.</p>
        </div>
        <div className="head-controls">
          <select value={selected} onChange={(e) => go("report", e.target.value === SAMPLE ? undefined : e.target.value)}>
            <option value={SAMPLE}>Sample report: seeded repo (recorded)</option>
            {runs.map((r) => <option key={r.id} value={r.id}>{r.id} · {r.repository} · {r.mode}</option>)}
          </select>
          <button className="btn" onClick={() => download("html")}>HTML</button>
          <button className="btn" onClick={() => download("pdf")}>PDF</button>
          <button className="btn" onClick={() => download("json")}>JSON</button>
        </div>
      </div>
      {selected !== SAMPLE && mode !== "live" && <Notice tone="warn">Not connected: showing the sample report instead of {selected}.</Notice>}
      {error && <Notice tone="bad">{error}</Notice>}
      {loading ? <Empty><Spinner /> loading report…</Empty> : report ? <ReportView report={report} live={mode === "live" && selected !== SAMPLE} /> : !error && <Empty>No report.</Empty>}
    </div>
  );
}

function ReportView({ report, live }: { report: Report; live: boolean }) {
  const es = report.executive_summary;
  const [sev, setSev] = useState<Set<string>>(new Set(SEVERITIES));
  const [cat, setCat] = useState("all");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<string | null>(report.findings[0]?.id ?? null);

  const findings = useMemo(() => report.findings.filter((f) =>
    sev.has(f.severity) && (cat === "all" || f.category === cat) &&
    (!q || `${f.title} ${f.file_path} ${f.cwe ?? ""} ${f.rule_id ?? ""} ${f.explanation}`.toLowerCase().includes(q.toLowerCase()))), [report, sev, cat, q]);
  const current = report.findings.find((f) => f.id === open) ?? null;
  const maxRisk = Math.max(1, ...report.findings_overview.top_risky_files.map((f) => f.risk_score));
  const toggle = (s: string) => setSev((old) => { const n = new Set(old); if (n.has(s)) n.delete(s); else n.add(s); return n; });
  const change = report.findings_overview.change_since_last_scan;

  return (
    <>
      <Card>
        <div className="report-head">
          <div>
            <div className="eyebrow">{es.mode === "pr" ? `Pull request #${es.pr_number}` : "Full repository scan"} · {es.scan_date}</div>
            <h3 className="report-title">{es.repository} <span className="muted">@ {es.branch_or_ref}</span></h3>
            <p>{es.narrative}</p>
            <div className="chips">
              <Badge tone={RISK_TONE[es.overall_risk] ?? "neutral"}>Overall risk: {es.overall_risk}</Badge>
              {es.gate_result && <DecisionBadge d={es.gate_result} />}
              <Badge tone={report.validation_record.status === "approved" ? "good" : "bad"}>Report {report.validation_record.status} · attempt {report.validation_record.attempts}</Badge>
              <Badge>prompt {es.model.prompt_version}</Badge>
              <Badge tone={es.model.llm_enabled ? "info" : "neutral"}>{es.model.llm_enabled ? `LLM: ${es.model.chat_deployment}` : "LLM off (analysers only)"}</Badge>
              <code className="muted small">{es.scan_id}</code>
            </div>
          </div>
        </div>
        <div className="stats">
          <Stat label="Validated findings" value={es.total_findings} sub={`${report.scope_and_method.candidates} candidates · ${report.scope_and_method.rejected_by_validator} rejected`} />
          <Stat label="Vulnerabilities" value={es.counts_by_category.vulnerability ?? 0} tone={(es.counts_by_category.vulnerability ?? 0) > 0 ? "bad" : "good"} />
          <Stat label="Bugs" value={es.counts_by_category.bug ?? 0} />
          <Stat label="Code smells" value={es.counts_by_category.code_smell ?? 0} />
          <Stat label="Since last scan" value={report.findings_overview.first_scan ? "first scan" : `${change.new} new`} sub={`${change.existing} existing · ${change.fixed} fixed · ${report.suppressed_findings.length} suppressed`} />
          <Stat label="Files scanned" value={report.scope_and_method.files_scanned.length} sub={`${report.scope_and_method.tokens.total_tokens} LLM tokens`} />
        </div>
        <SeverityBar counts={es.counts_by_severity} />
      </Card>

      <div className="grid-2">
        <Card title="Tools (via analysis-mcp)">
          <div className="chips">
            {Object.entries(es.tools).map(([t, v]) => <Badge key={t} tone={v.available ? "good" : "neutral"} title={v.available ? "" : "not available on this host"}>{v.available ? `${t} · ${v.count}` : `${t} · n/a`}</Badge>)}
          </div>
          <h5>Knowledge sources (RAG)</h5>
          <div className="chips">{report.scope_and_method.knowledge_sources.map((k) => <Badge key={k}>{k}</Badge>)}</div>
        </Card>
        <Card title="Top risky files">
          {report.findings_overview.top_risky_files.slice(0, 6).map((f) => (
            <div key={f.file} className="riskrow">
              <code>{f.file}</code>
              <div className="risk-track"><div style={{ width: `${(f.risk_score / maxRisk) * 100}%` }} /></div>
              <span>{f.risk_score}</span>
            </div>
          ))}
        </Card>
      </div>

      <Card title={`Findings (${findings.length}/${report.findings.length})`}>
        <div className="filters">
          {SEVERITIES.map((s) => (
            <button key={s} className={`chip sev-chip ${sev.has(s) ? "on" : ""}`} onClick={() => toggle(s)}><i className={`bg-${s}`} />{s} {es.counts_by_severity[s] ?? 0}</button>
          ))}
          <select value={cat} onChange={(e) => setCat(e.target.value)}>
            <option value="all">All categories</option>
            {Object.keys(CATEGORY_LABEL).map((c) => <option key={c} value={c}>{CATEGORY_LABEL[c]}</option>)}
          </select>
          <input className="search" placeholder="Search title, file, CWE, rule…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <div className="findings-layout">
          <div className="findings-list">
            {findings.length === 0 && <Empty>No findings match the filters.</Empty>}
            {findings.map((f) => (
              <button key={f.id} className={`frow ${open === f.id ? "sel" : ""}`} onClick={() => setOpen(f.id)}>
                <Sev s={f.severity} />
                <div className="frow-main">
                  <div className="frow-title">{f.title}</div>
                  <div className="frow-sub"><code>{f.file_path}:{f.start_line}</code> · {CATEGORY_LABEL[f.category]}{f.cwe ? ` · ${f.cwe}` : ""}</div>
                </div>
                {f.status && f.status !== "new" && <Badge>{f.status}</Badge>}
              </button>
            ))}
          </div>
          <div className="finding-detail">
            {current ? <FindingDetail f={current} repository={es.repository} live={live} /> : <Empty>Select a finding.</Empty>}
          </div>
        </div>
      </Card>

      <div className="grid-2">
        <Card title={`Report validation: ${report.validation_record.validator}`}>
          <p>Status <Badge tone={report.validation_record.status === "approved" ? "good" : "bad"}>{report.validation_record.status}</Badge> after {report.validation_record.attempts} attempt(s).
            {report.validation_record.defects.length === 0 ? " No defects." : ` ${report.validation_record.defects.length} defect(s) recorded.`}</p>
          <ul className="checklist">{report.validation_record.checks_performed.map((c) => <li key={c}>{c}</li>)}</ul>
          {report.validation_record.defects.length > 0 && (
            <ul className="plain">{report.validation_record.defects.map((d, i) => <li key={i} className="bad-text">{d.check ?? d.type}{d.finding_id ? ` (${d.finding_id})` : ""}: {d.message ?? d.detail}</li>)}</ul>
          )}
        </Card>
        <Card title="Dependencies & secrets">
          <h5>Vulnerable packages</h5>
          {report.dependency_and_secret_scan.vulnerable_packages.length === 0 ? <p className="muted">None.</p> : (
            <ul className="plain">{report.dependency_and_secret_scan.vulnerable_packages.map((p) => <li key={p.id}><b>{p.title}</b> <span className="muted">{p.fix}</span></li>)}</ul>
          )}
          <h5>Secrets (masked)</h5>
          {report.dependency_and_secret_scan.secrets.length === 0 ? <p className="muted">None.</p> : (
            <ul className="plain">{report.dependency_and_secret_scan.secrets.map((s) => <li key={s.id}><code>{s.file_path}:{s.line}</code> <code className="masked">{s.evidence_masked}</code></li>)}</ul>
          )}
          <p className="muted small">Secrets are masked everywhere: report, PR annotations and logs.</p>
        </Card>
      </div>

      <div className="grid-2">
        <Card title="Recommendations">
          {(["fix_first", "fix_next", "backlog"] as const).map((k) => report.recommendations[k].length > 0 && (
            <div key={k}><h5>{k.replace("_", " ")}</h5><ol className="small">{report.recommendations[k].map((r) => <li key={r}>{r}</li>)}</ol></div>
          ))}
        </Card>
        <Card title={`Suppressed findings (${report.suppressed_findings.length})`}>
          {report.suppressed_findings.length === 0 ? <p className="muted">None. A finding marked as a false positive or accepted risk moves here on the next scan, with who decided and why.</p> : (
            <ul className="plain">{report.suppressed_findings.map((f) => (
              <li key={f.fingerprint}><Sev s={f.severity} /> {f.title} <code>{f.file_path}:{f.start_line}</code>
                <div className="muted small">{f.suppressed_by?.decision} by {f.suppressed_by?.user}: {f.suppressed_by?.reason}</div></li>))}</ul>
          )}
          <h5>Limitations</h5>
          <ul className="plain small muted">{report.appendix.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
        </Card>
      </div>
    </>
  );
}

function FindingDetail({ f, repository, live }: { f: Finding; repository: string; live: boolean }) {
  const { api } = useStore();
  const [fb, setFb] = useState<{ decision: string } | null>(null);
  const [user, setUser] = useState("");
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<{ tone: "good" | "bad"; text: string } | null>(null);
  useEffect(() => { setFb(null); setMsg(null); }, [f.id]);

  const submit = async () => {
    if (!fb) return;
    try {
      await api.feedback({ repository, fingerprint: f.fingerprint, decision: fb.decision, user, reason });
      setMsg({ tone: "good", text: `Recorded in memory. On the next scan of ${repository} this finding moves to “Suppressed findings” and won't block a PR.` });
      setFb(null);
    } catch (e) { setMsg({ tone: "bad", text: (e as Error).message }); }
  };
  const url = cweUrl(f.cwe);

  return (
    <div>
      <div className="fd-head">
        <Sev s={f.severity} />
        <h4>{f.title}</h4>
      </div>
      <div className="chips">
        <Badge>{CATEGORY_LABEL[f.category]}</Badge>
        {f.cwe && (url ? <a className="badge badge-info" href={url} target="_blank" rel="noreferrer">{f.cwe} ↗</a> : <Badge tone="info">{f.cwe}</Badge>)}
        {f.owasp && <Badge tone="info">{f.owasp}</Badge>}
        {f.rule_id && <Badge>{f.rule_id}</Badge>}
        {f.tool && <Badge>found by {f.tool}</Badge>}
        {f.confidence !== undefined && <Badge>confidence {Math.round(f.confidence * 100)}%</Badge>}
        {f.status && <Badge tone={f.status === "new" ? "warn" : "neutral"}>{f.status}</Badge>}
      </div>
      <h5><code>{f.file_path}</code> lines {f.start_line}–{f.end_line}</h5>
      <Code code={f.evidence} start={f.start_line} />
      <h5>Why it matters</h5>
      <p>{f.explanation}</p>
      <h5>Suggested fix</h5>
      <p className="fix">{f.suggested_fix}</p>
      {f.citations && f.citations.length > 0 && (
        <>
          <h5>Citations (RAG)</h5>
          <ul className="plain small">{f.citations.map((c, i) => <li key={i}>{typeof c === "string" ? c : `${c.title ?? c.id ?? ""} ${c.source ? "· " + c.source : ""}`}</li>)}</ul>
        </>
      )}
      {f.validation_note && <p className="muted small">✓ Validator: {f.validation_note}</p>}
      <p className="muted small">fingerprint <code>{f.fingerprint}</code></p>
      {live && (
        <div className="feedback">
          {!fb ? (
            <div className="chips">
              <span className="muted small">Reviewer feedback (stored in long-term memory):</span>
              <button className="chip" onClick={() => setFb({ decision: "false_positive" })}>Mark false positive</button>
              <button className="chip" onClick={() => setFb({ decision: "accepted_risk" })}>Accept risk</button>
              <button className="chip" onClick={() => setFb({ decision: "fixed" })}>Mark fixed</button>
            </div>
          ) : (
            <div className="form-row">
              <label>Your name<input value={user} onChange={(e) => setUser(e.target.value)} /></label>
              <label className="grow">Reason<input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. test fixture, not deployed" /></label>
              <button className="btn primary" disabled={!user.trim()} onClick={submit}>Save {fb.decision.replace("_", " ")}</button>
              <button className="btn" onClick={() => setFb(null)}>Cancel</button>
            </div>
          )}
          {msg && <Notice tone={msg.tone}>{msg.text}</Notice>}
        </div>
      )}
    </div>
  );
}
