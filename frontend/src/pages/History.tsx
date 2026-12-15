import { useEffect, useState } from "react";
import { Card, DecisionBadge, Empty, Notice, SeverityBar, Spinner, StatusBadge, fmtTime } from "../components/ui";
import { useStore } from "../store";
import type { Run } from "../types";

export default function History() {
  const { api, mode, go, snapshot } = useStore();
  const [runs, setRuns] = useState<Run[] | null>(null);
  const [error, setError] = useState("");

  const load = () => {
    setError("");
    api.scans(100).then(setRuns).catch((e) => { setError((e as Error).message); setRuns([]); });
  };
  useEffect(() => { if (mode === "live") load(); }, [mode]); // eslint-disable-line react-hooks/exhaustive-deps

  const openRun = (r: Run) => {
    if (r.simulation) go("pr", r.id);
    else if (r.report_token) go("report", r.id);
  };

  if (mode !== "live") {
    const s = snapshot.sample_report?.executive_summary;
    return (
      <div className="page">
        <h2>Scan history</h2>
        <Notice tone="warn">The run history lives in the memory store (Cosmos DB or the local JSON store) and needs the live API. These are the recorded runs:</Notice>
        <Card>
          <table className="table">
            <thead><tr><th>Run</th><th>Mode</th><th>Result</th></tr></thead>
            <tbody>
              {s && <tr className="click" onClick={() => go("report")}><td><code>{s.scan_id}</code></td><td>full · {s.repository}</td><td>{s.total_findings} findings · risk {s.overall_risk}</td></tr>}
              {snapshot.pr_offline.map((p) => <tr key={p.scenario} className="click" onClick={() => go("pr")}><td><code>pr-offline-{p.scenario}</code></td><td>pr</td><td><DecisionBadge d={p.actual} /></td></tr>)}
            </tbody>
          </table>
        </Card>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-head">
        <div><h2>Scan history</h2><p className="muted">Every run is stored with its status, decision, metrics and the path it took through the graph.</p></div>
        <button className="btn" onClick={load}>↻ Refresh</button>
      </div>
      {error && <Notice tone="bad">{error}</Notice>}
      {!runs ? <Empty><Spinner /> loading…</Empty> : runs.length === 0 ? <Empty>No runs yet. Start one from “Run a scan” or “PR security gate”.</Empty> : (
        <Card>
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Run</th><th>Mode</th><th>Repository</th><th>Status</th><th>Decision</th><th>Findings</th><th style={{ minWidth: 160 }}>Severity</th><th>Duration</th><th>Started</th></tr></thead>
              <tbody>{runs.map((r) => (
                <tr key={r.id} className={r.simulation || r.report_token ? "click" : ""} onClick={() => openRun(r)}>
                  <td><code>{r.id}</code></td>
                  <td>{r.simulation ? "PR (simulated)" : r.mode === "pr" ? `PR #${r.pr_number}` : "full"}</td>
                  <td>{r.repository}</td>
                  <td><StatusBadge s={r.status} />{r.errors && r.errors.length > 0 && <div className="bad-text small" title={r.errors.join("\n")}>{r.errors[0].slice(0, 60)}</div>}</td>
                  <td>{r.mode === "pr" ? <DecisionBadge d={r.decision} /> : "—"}</td>
                  <td>{r.validated_count ?? "—"}</td>
                  <td>{r.severity_counts ? <SeverityBar counts={r.severity_counts} /> : "—"}</td>
                  <td>{r.duration_seconds !== undefined ? `${r.duration_seconds}s` : "—"}</td>
                  <td>{fmtTime(r.created_at)}</td>
                </tr>))}</tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
