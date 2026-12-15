import { Badge, Card, DecisionBadge, Meter, Notice, Sev, fmtTime, pct } from "../components/ui";
import { useStore } from "../store";

export default function Evaluation() {
  const { snapshot } = useStore();
  const { sheet, score, ground_truth } = snapshot.evaluation;
  const latest = sheet[sheet.length - 1];
  const missed = new Set((score?.missed ?? []).map((m) => m.split(" ")[0]));
  const prs = snapshot.pr_offline;
  const prOk = prs.filter((p) => p.correct).length;
  const retrievalOk = snapshot.retrieval.filter((r) => r.relevant_in_top5 === "True").length;
  const validity = latest?.report_validity ? parseFloat(latest.report_validity) / 100 : null;

  return (
    <div className="page">
      <h2>Evaluation</h2>
      <p className="muted">Measured against a seeded repository with 24 known defects (<code>evaluation/ground_truth.csv</code>), the 10-PR test set and 10 retrieval queries.
        Recorded {fmtTime(snapshot.generated_at)}. Refresh with <code>python -m evaluation.evaluate</code>, <code>python -m evaluation.pr_scenarios.run_offline</code>, then <code>npm run sync-data</code>.</p>
      {latest?.llm_enabled === "False" && (
        <Notice tone="info">This run used the <b>deterministic analysers only</b> (no Azure OpenAI). The 3 missed defects (a None dereference, an off-by-one and duplicated logic) are the kind that LLM reasoning is meant to catch.</Notice>
      )}

      <Card title="Targets">
        <div className="meters">
          <Meter label="Recall (all defects)" value={score?.recall ?? null} target={0.8} format={pct} />
          <Meter label="Vulnerability recall" value={score?.vuln_recall ?? null} target={0.9} format={pct} />
          <Meter label="Precision" value={score?.precision ?? null} target={0.8} format={pct} />
          <Meter label="Severity accuracy" value={score?.severity_accuracy ?? null} target={0.8} format={pct} />
          <Meter label="Report validity" value={validity} target={1} format={pct} />
          <Meter label="PR decision accuracy" value={prs.length ? prOk / prs.length : null} target={1} format={(v) => `${Math.round(v * prs.length)}/${prs.length}`} />
          <Meter label="RAG retrieval (top-5)" value={snapshot.retrieval.length ? retrievalOk / snapshot.retrieval.length : null} target={0.9} format={(v) => `${Math.round(v * snapshot.retrieval.length)}/${snapshot.retrieval.length}`} />
        </div>
      </Card>

      <Card title="Runs and experiments">
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>When</th><th>Variant</th><th>LLM</th><th>Findings</th><th>Found / seeded</th><th>Recall</th><th>Vuln recall</th><th>Precision</th><th>F1</th><th>Severity acc.</th><th>Report</th><th>Duration</th><th>Tokens</th></tr></thead>
            <tbody>{sheet.map((r, i) => (
              <tr key={i}><td>{r.timestamp}</td><td>{r.variant}</td><td>{r.llm_enabled === "True" ? "on" : "off"}</td><td>{r.findings}</td><td>{r.found}/{r.seeded}</td>
                <td>{r.recall}</td><td>{r.vuln_recall}</td><td>{r.precision}</td><td>{r.f1}</td><td>{r.severity_accuracy}</td><td>{r.report_validity}</td><td>{r.duration_s}s</td><td>{r.tokens}</td></tr>))}</tbody>
          </table>
        </div>
        <p className="muted small">Run <code>python -m evaluation.evaluate --experiment</code> with Azure OpenAI to add prompt v1/v2 and RAG off/k3/k6 rows.</p>
      </Card>

      <Card title={`Ground truth: ${ground_truth.length - missed.size}/${ground_truth.length} detected`}>
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th></th><th>ID</th><th>File</th><th>Lines</th><th>Category</th><th>Severity</th><th>CWE</th><th>Defect</th></tr></thead>
            <tbody>{ground_truth.map((g) => {
              const hit = !missed.has(g.id);
              return (
                <tr key={g.id} className={hit ? "" : "row-miss"}>
                  <td>{hit ? <span className="good-text">✓</span> : <span className="bad-text" title="missed">✗</span>}</td>
                  <td>{g.id}</td><td><code>{g.file}</code></td><td>{g.start_line}–{g.end_line}</td><td>{g.category.replace("_", " ")}</td>
                  <td><Sev s={g.severity} /></td><td>{g.cwe}</td><td>{g.description}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      </Card>

      <div className="grid-2">
        <Card title={`PR gate test set: ${prOk}/${prs.length}`}>
          <table className="table">
            <thead><tr><th>Scenario</th><th>Expected</th><th>Actual</th><th>Check</th><th>Annot.</th><th>Time</th></tr></thead>
            <tbody>{prs.map((p) => (
              <tr key={p.scenario}><td>{p.correct ? "✓" : "✗"} {p.scenario}</td><td><DecisionBadge d={p.expected} /></td><td><DecisionBadge d={p.actual} /></td>
                <td><Badge tone={p.check_conclusion === "failure" ? "bad" : p.check_conclusion === "success" ? "good" : "warn"}>{p.check_conclusion}</Badge></td><td>{p.annotations}</td><td>{p.duration_s}s</td></tr>))}</tbody>
          </table>
          {snapshot.pr_live.length > 0 && <p className="muted small">Live GitHub results: {snapshot.pr_live.filter((r) => r.correct === "True").length}/{snapshot.pr_live.length} (pr_gate_results.csv).</p>}
        </Card>
        <Card title={`RAG retrieval: ${retrievalOk}/${snapshot.retrieval.length}`}>
          <table className="table">
            <thead><tr><th></th><th>Query</th><th>Expected</th><th>Top hit</th></tr></thead>
            <tbody>{snapshot.retrieval.map((r) => (
              <tr key={r.query}><td>{r.relevant_in_top5 === "True" ? <span className="good-text">✓</span> : <span className="bad-text">✗</span>}</td><td>{r.query}</td><td>{r.expected}</td><td className="small">{r.top_title}</td></tr>))}</tbody>
          </table>
        </Card>
      </div>
    </div>
  );
}
