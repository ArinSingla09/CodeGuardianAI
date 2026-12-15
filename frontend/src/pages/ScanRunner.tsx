import { useEffect, useRef, useState } from "react";
import { poll } from "../api";
import { Badge, Card, Notice, Pipeline, SeverityBar, Spinner, Stat, StatusBadge, fmtTime } from "../components/ui";
import { useStore } from "../store";
import type { Run } from "../types";

export default function ScanRunner() {
  const { api, mode, status, go } = useStore();
  const [repo, setRepo] = useState("evaluation/seeded_repo");
  const [ref, setRef] = useState("main");
  const [fault, setFault] = useState(false);
  const [run, setRun] = useState<Run | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const cancelled = useRef(false);

  useEffect(() => () => { cancelled.current = true; }, []);

  const start = async () => {
    setError(""); setRun(null); setBusy(true);
    try {
      const { scan_id } = await api.startScan({ repo: repo.trim(), ref: ref.trim() || "main", mode: "full", force_report_defect: fault || undefined });
      setRun({ id: scan_id, status: "queued", mode: "full" });
      await poll(api, scan_id, setRun, () => cancelled.current);
    } catch (e) {
      setError((e as Error).message);
    }
    setBusy(false);
  };

  const open = async (fmt: "html" | "pdf" | "json") => {
    if (!run) return;
    try { window.open(await api.reportLink(run.id, fmt), "_blank"); } catch (e) { setError((e as Error).message); }
  };

  const live = mode === "live";
  const faultAllowed = !!status?.config.fault_injection;
  const done = run && run.duration_seconds !== undefined;

  return (
    <div className="page">
      <h2>Run a full-repository scan</h2>
      <p className="muted">Starts the LangGraph workflow through <code>POST /scans</code>. The orchestrator clones the repository through repo-mcp, fans out to the
        scanner agent over A2A, validates every finding, builds the report and validates it, then stores the HTML, PDF and JSON versions.</p>
      {!live && <Notice tone="warn">Running a scan needs the live orchestrator. In snapshot mode, open the <button className="link" onClick={() => go("report")}>sample report</button> instead.</Notice>}

      <Card title="Scan request">
        <div className="form-row">
          <label className="grow">Repository<input value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="https://github.com/<owner>/<repo>.git or a local path" /></label>
          <label>Branch / ref<input value={ref} onChange={(e) => setRef(e.target.value)} /></label>
        </div>
        <div className="chips">
          <span className="muted small">Presets:</span>
          <button className="chip" onClick={() => setRepo("evaluation/seeded_repo")}>Seeded test repo (local path)</button>
          <button className="chip" onClick={() => setRepo("https://github.com/<you>/codeguardian-seeded.git")}>Seeded repo on GitHub</button>
        </div>
        <label className={`check ${faultAllowed ? "" : "disabled"}`} title={faultAllowed ? "" : "Set DEBUG_ALLOW_FAULT_INJECTION=true on the orchestrator to enable"}>
          <input type="checkbox" checked={fault} disabled={!faultAllowed} onChange={(e) => setFault(e.target.checked)} />
          Corrupt the report on purpose (fault-injection test: the report validator should catch it, loop back once, then fail closed)
        </label>
        <div className="form-actions">
          <button className="btn primary" onClick={start} disabled={!live || busy || !repo.trim()}>{busy ? <><Spinner /> Scanning…</> : "▶ Start scan"}</button>
          {status?.config.allow_local_paths === false && repo && !repo.startsWith("http") && <span className="bad-text small">Local paths are disabled on this orchestrator (ALLOW_LOCAL_PATHS); use a Git URL.</span>}
        </div>
        {error && <Notice tone="bad">{error}</Notice>}
      </Card>

      {run && (
        <Card title={<>Scan <code>{run.id}</code> <StatusBadge s={run.status} /></>} actions={run.created_at && <span className="muted small">started {fmtTime(run.created_at)}</span>}>
          <Pipeline mode="full" trail={run.trail} step={run.step} status={run.status} />
          {run.trail && run.trail.length > 0 && (
            <div className="trail">
              {run.trail.map((t, i) => <span key={i}><code>{t.node}</code> <span className="muted">+{t.at}s</span></span>)}
            </div>
          )}
          {done && (
            <>
              <div className="stats">
                <Stat label="Validated findings" value={run.validated_count ?? 0} sub={`${run.candidate_count ?? 0} candidates · ${run.rejected_count ?? 0} rejected`} />
                <Stat label="Duration" value={`${run.duration_seconds}s`} sub={`${run.tool_calls ?? 0} MCP tool calls`} />
                <Stat label="Report attempts" value={run.report_attempts ?? "—"} sub="report validation loop" tone={run.report_attempts === 1 ? "good" : "warn"} />
                <Stat label="LLM tokens" value={run.tokens?.total_tokens ?? 0} sub={`${run.tokens?.llm_calls ?? 0} calls`} />
                <Stat label="Since last scan" value={`${run.changes?.new ?? 0} new`} sub={`${run.changes?.existing ?? 0} existing · ${run.changes?.fixed ?? 0} fixed · ${run.suppressed_count ?? 0} suppressed`} />
              </div>
              {run.severity_counts && <SeverityBar counts={run.severity_counts} />}
              {run.errors && run.errors.length > 0 && (
                <Notice tone={run.status === "failed" ? "bad" : "warn"}>
                  <b>{run.status === "failed" ? "Failed closed:" : "Warnings:"}</b>
                  <ul className="plain">{run.errors.map((e, i) => <li key={i}>{e}</li>)}</ul>
                </Notice>
              )}
              {run.report_url && run.status !== "failed" && (
                <div className="form-actions">
                  <button className="btn primary" onClick={() => go("report", run.id)}>Explore findings →</button>
                  <button className="btn" onClick={() => open("html")}>HTML report</button>
                  <button className="btn" onClick={() => open("pdf")}>PDF report</button>
                  <button className="btn" onClick={() => open("json")}>JSON</button>
                  <Badge tone="good">report validated</Badge>
                </div>
              )}
            </>
          )}
        </Card>
      )}
    </div>
  );
}
