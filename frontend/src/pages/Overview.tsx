import { Card, Notice, Pipeline, Stat, fmtTime, pct } from "../components/ui";
import { useStore } from "../store";

const AGENTS = [
  ["Orchestrator", "LangGraph state machine: fan-out, retries, checkpoints, human review"],
  ["Code Scanner", "Static analysers via MCP plus LLM reasoning with RAG citations"],
  ["Code Validation", "Checks each finding against the real file; anti-injection safety rail"],
  ["Report Generation", "HTML / PDF / JSON report with fixes and CWE / OWASP references"],
  ["Report Validation", "Mechanical checks plus Foundry-hosted judgement; loops back on defects"],
  ["PR Gate", "Deterministic policy → GitHub check run, annotations, approve / block"],
];

export default function Overview() {
  const { snapshot, mode, status, go } = useStore();
  const score = snapshot.evaluation.score;
  const latest = snapshot.evaluation.sheet[snapshot.evaluation.sheet.length - 1];
  const prs = snapshot.pr_offline;
  const prOk = prs.filter((p) => p.correct).length;
  const retrievalOk = snapshot.retrieval.filter((r) => r.relevant_in_top5 === "True").length;
  const up = status?.services.filter((s) => s.status === "up").length ?? 0;
  const base = import.meta.env.BASE_URL;

  return (
    <div className="page">
      <div className="hero">
        <div>
          <div className="eyebrow">Capstone · agentic AI on Azure</div>
          <h1>CodeGuardian AI</h1>
          <p className="lead">Multi-agent code review that finds vulnerabilities, bugs and code smells, validates every finding against the code,
            writes a verified report and blocks risky pull requests. <b>Analysers find the evidence, the LLM explains it, and deterministic code makes the decision.</b></p>
          <div className="hero-actions">
            <button className="btn primary" onClick={() => go("scan")}>▶ Run a scan</button>
            <button className="btn" onClick={() => go("pr")}>⛊ Simulate a PR</button>
            <button className="btn" onClick={() => go("report")}>▤ Open a report</button>
          </div>
        </div>
        <div className="hero-status">
          {mode === "live" ? (
            <>
              <div className="hero-big">{up}/{status?.services.length}</div>
              <div>services healthy</div>
              <button className="link" onClick={() => go("health")}>view system health →</button>
            </>
          ) : (
            <>
              <div className="hero-big small">Snapshot</div>
              <div className="muted">Results recorded {fmtTime(snapshot.generated_at)}</div>
              <div className="muted">Start the orchestrator to switch to live data.</div>
            </>
          )}
        </div>
      </div>

      {mode === "snapshot" && (
        <Notice tone="warn">The dashboard can't reach the orchestrator, so it shows the recorded evaluation results.
          Start it with <code>uvicorn services.orchestrator.main:app --port 8000</code> (README §2), or set the URL using the connection button in the sidebar.</Notice>
      )}

      <div className="stats">
        <Stat label="Recall (all defects)" value={score ? pct(score.recall) : "—"} sub={score ? `${score.found}/${score.seeded} seeded defects found` : ""} tone={score && score.recall >= 0.8 ? "good" : undefined} />
        <Stat label="Vulnerability recall" value={score ? pct(score.vuln_recall) : "—"} sub="target ≥ 90%" tone={score && score.vuln_recall >= 0.9 ? "good" : undefined} />
        <Stat label="Precision" value={score ? pct(score.precision) : "—"} sub={score ? `${score.false_positives} false positives` : ""} tone={score && score.precision >= 0.8 ? "good" : undefined} />
        <Stat label="PR decision accuracy" value={prs.length ? `${prOk}/${prs.length}` : "—"} sub="10-PR test set" tone={prOk === prs.length && prs.length ? "good" : undefined} />
        <Stat label="Report validity" value={latest?.report_validity ?? "—"} sub="passed validation first time" tone="good" />
        <Stat label="RAG retrieval" value={`${retrievalOk}/${snapshot.retrieval.length}`} sub="relevant source in top 5" tone={retrievalOk >= 9 ? "good" : undefined} />
      </div>
      {latest && latest.llm_enabled === "False" && (
        <p className="muted small-note">These figures come from the deterministic analysers only (no Azure OpenAI). Re-run <code>python -m evaluation.evaluate --experiment</code> with Azure configured, then <code>npm run sync-data</code>.</p>
      )}

      <div className="grid-2">
        <Card title="Architecture" className="span-2">
          <a href={`${base}architecture.svg`} target="_blank" rel="noreferrer"><img className="arch" src={`${base}architecture.svg`} alt="CodeGuardian AI architecture: six agents connected over A2A, three MCP tool servers, Azure services" /></a>
        </Card>
        <Card title="Workflow (LangGraph)">
          <p className="muted">Every scan follows this graph. Report defects loop back to "Build report" (at most 2 attempts), and any failure ends in a fail-closed state.</p>
          <Pipeline mode="pr" trail={["prepare_repo", "scan", "validate_findings", "build_report", "validate_report", "decide_pr", "publish", "human_review"]} status="completed" />
        </Card>
        <Card title="Six agents">
          <ul className="agent-list">
            {AGENTS.map(([n, d]) => <li key={n}><b>{n}</b><span>{d}</span></li>)}
          </ul>
        </Card>
      </div>
    </div>
  );
}
