import { useCallback, useEffect, useRef, useState } from "react";
import { poll } from "../api";
import { Badge, Card, Code, DecisionBadge, Empty, Markdown, Notice, Pipeline, Spinner, StatusBadge, fmtTime } from "../components/ui";
import { useStore } from "../store";
import type { Decision, GithubCall, Run, Scenario } from "../types";

interface Result {
  run?: Run;
  calls?: GithubCall[];
  busy?: boolean;
  error?: string;
  recorded?: boolean; // from the offline snapshot
}

interface View {
  decision?: Decision | null;
  status?: string;
  trail?: string[];
  check?: GithubCall;
  review?: GithubCall;
  comments: GithubCall[];
  reasons: string[];
}

function toView(r: Result | undefined, snapshotView: View | undefined): View | undefined {
  if (!r) return undefined;
  if (r.recorded) return snapshotView;
  const calls = r.calls ?? [];
  return {
    decision: r.run?.decision,
    status: r.run?.status,
    trail: r.run?.trail?.map((t) => t.node),
    check: [...calls].reverse().find((c) => c.tool === "update_check_run") ?? calls.find((c) => c.tool === "create_check_run"),
    review: [...calls].reverse().find((c) => c.tool === "submit_review"),
    comments: calls.filter((c) => c.tool === "post_comment"),
    reasons: r.run?.decision_detail?.reasons ?? [],
  };
}

export default function PrGate({ scanId }: { scanId?: string }) {
  const { api, mode, status, snapshot } = useStore();
  const live = mode === "live";
  const simOk = live && !!status?.pr_simulation.available;
  const [scenarios, setScenarios] = useState<Scenario[]>([]);
  const [results, setResults] = useState<Record<string, Result>>({});
  const [selected, setSelected] = useState<string>("");
  const [realPrs, setRealPrs] = useState<Run[]>([]);
  const cancelled = useRef(false);
  useEffect(() => () => { cancelled.current = true; }, []);

  const offline = Object.fromEntries(snapshot.pr_offline.map((p) => [p.scenario, p]));
  const snapshotView = (name: string): View | undefined => {
    const p = offline[name];
    if (!p) return undefined;
    return {
      decision: p.actual, status: p.actual === "BLOCK" ? "awaiting_review" : "completed", trail: p.trail,
      check: { tool: "update_check_run", at: "", conclusion: p.check_conclusion, title: p.check_title, annotations: p.annotations_detail },
      review: { tool: "submit_review", at: "", event: p.review_event, body: p.review_body }, comments: [], reasons: p.reasons,
    };
  };

  // load scenarios + the latest result per scenario
  useEffect(() => {
    if (mode === "checking") return;
    if (simOk) {
      api.scenarios().then(setScenarios).catch(() => setScenarios([]));
      api.scans(100).then((runs) => {
        setRealPrs(runs.filter((r) => r.mode === "pr" && !r.simulation));
        const latest: Record<string, Result> = {};
        for (const r of runs) if (r.simulation && !latest[r.simulation.scenario]) latest[r.simulation.scenario] = { run: r };
        // live runs only: drop recorded entries, keep anything started in this session
        setResults((old) => ({ ...latest, ...Object.fromEntries(Object.entries(old).filter(([, v]) => !v.recorded)) }));
        if (scanId) {
          const hit = runs.find((r) => r.id === scanId);
          if (hit?.simulation) setSelected(hit.simulation.scenario);
        }
      }).catch(() => undefined);
    } else {
      setScenarios(snapshot.pr_offline.map((p) => ({ name: p.scenario, title: p.title, expected: p.expected, files: p.files ?? {} })));
      setResults(Object.fromEntries(snapshot.pr_offline.map((p) => [p.scenario, { recorded: true }])));
      if (live) api.scans(100).then((runs) => setRealPrs(runs.filter((r) => r.mode === "pr"))).catch(() => undefined);
    }
  }, [mode, simOk, live, api, snapshot, scanId]);

  useEffect(() => { if (!selected && scenarios.length) setSelected(scenarios[0].name); }, [scenarios, selected]);

  // fetch GitHub calls for a live result that doesn't have them yet
  const refreshCalls = useCallback(async (name: string, run: Run) => {
    const pr = run.pr_number ?? run.request?.pr_number;
    if (!pr) return;
    const { calls } = await api.github(pr).catch(() => ({ calls: [] as GithubCall[] }));
    setResults((o) => ({ ...o, [name]: { ...o[name], calls } }));
  }, [api]);

  useEffect(() => {
    const r = results[selected];
    if (r?.run && !r.calls && !r.busy) void refreshCalls(selected, r.run);
  }, [selected, results, refreshCalls]);

  const runOne = async (name: string) => {
    setResults((o) => ({ ...o, [name]: { busy: true } }));
    try {
      const { scan_id, pr_number } = await api.simulate(name);
      const final = await poll(api, scan_id, (run) => setResults((o) => ({ ...o, [name]: { ...o[name], run, busy: true } })), () => cancelled.current);
      const { calls } = await api.github(pr_number);
      setResults((o) => ({ ...o, [name]: { run: { ...final, pr_number }, calls, busy: false } }));
    } catch (e) {
      setResults((o) => ({ ...o, [name]: { busy: false, error: (e as Error).message } }));
    }
  };

  const runAll = async () => {
    const queue = [...scenarios.map((s) => s.name)];
    const worker = async () => { for (let n = queue.shift(); n; n = queue.shift()) await runOne(n); };
    await Promise.all([worker(), worker(), worker()]);
  };

  const decided = scenarios.filter((s) => toView(results[s.name], snapshotView(s.name))?.decision);
  const correct = decided.filter((s) => toView(results[s.name], snapshotView(s.name))?.decision === s.expected);
  const anyBusy = Object.values(results).some((r) => r.busy);
  const sc = scenarios.find((s) => s.name === selected);
  const view = toView(results[selected], snapshotView(selected));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h2>PR security gate</h2>
          <p className="muted">A pull request webhook triggers a diff scan. A <b>deterministic policy</b> blocks when a critical or major vulnerability, bug or error is
            validated <i>and</i> sits in the changed code. Results go back to GitHub as a check run, line annotations and a review. A blocked PR can be overridden with a recorded reason.</p>
        </div>
        {simOk && <button className="btn primary" onClick={runAll} disabled={anyBusy}>{anyBusy ? <><Spinner /> Running…</> : "▶ Run all 10 scenarios"}</button>}
      </div>

      {!live && <Notice tone="warn">Snapshot mode: showing results recorded by <code>python -m evaluation.pr_scenarios.run_offline</code> (the real workflow with a GitHub stand-in).</Notice>}
      {live && !simOk && <Notice tone="info">PR simulation is off on this deployment ({status?.pr_simulation.reason}). Real pull requests that came in through the GitHub webhook are listed below. Recorded offline results are shown for the test set.</Notice>}
      {simOk && <Notice tone="info">Simulation mode: each scenario is applied to a copy of the seeded repository and run through the <b>real</b> LangGraph workflow and agents. Only GitHub is replaced by an in-process stand-in that records what would have been sent.</Notice>}

      <div className="stats narrow">
        <div className={`stat ${decided.length && correct.length === decided.length ? "stat-good" : ""}`}>
          <div className="stat-label">Decision accuracy</div>
          <div className="stat-value">{correct.length}/{decided.length || scenarios.length}</div>
          <div className="stat-sub">{decided.length < scenarios.length ? `correct so far · ${scenarios.length - decided.length} of ${scenarios.length} not run yet` : "target 10/10"}</div>
        </div>
      </div>

      <div className="pr-layout">
        <div className="scenario-list">
          {scenarios.map((s) => {
            const r = results[s.name];
            const v = toView(r, snapshotView(s.name));
            const ok = v?.decision ? v.decision === s.expected : null;
            return (
              <button key={s.name} className={`scenario ${selected === s.name ? "sel" : ""}`} onClick={() => setSelected(s.name)}>
                <div className="scenario-top">
                  <b>{s.name}</b>
                  {r?.busy ? <Spinner /> : ok === null ? <span className="muted">–</span> : ok ? <span className="good-text">✓</span> : <span className="bad-text">✗</span>}
                </div>
                <div className="muted small">{s.title}</div>
                <div className="scenario-badges">
                  <span className="muted small">expect</span> <DecisionBadge d={s.expected} />
                  {v?.decision && <><span className="muted small">got</span> <DecisionBadge d={v.decision} /></>}
                </div>
              </button>
            );
          })}
        </div>

        <div>
          {!sc ? <Empty>Select a scenario.</Empty> : (
            <ScenarioDetail sc={sc} result={results[selected]} view={view} simOk={simOk} onRun={() => runOne(sc.name)}
              onOverridden={(run) => { setResults((o) => ({ ...o, [sc.name]: { ...o[sc.name], run: { ...o[sc.name]?.run, ...run } } })); void refreshCalls(sc.name, { ...results[sc.name]!.run!, ...run }); }} />
          )}
        </div>
      </div>

      {live && realPrs.length > 0 && (
        <Card title="Real pull requests (GitHub webhook)">
          <table className="table">
            <thead><tr><th>Run</th><th>Repository</th><th>PR</th><th>Status</th><th>Decision</th><th>Findings</th><th>Duration</th><th>When</th></tr></thead>
            <tbody>{realPrs.map((r) => (
              <tr key={r.id}><td><code>{r.id}</code></td><td>{r.repository}</td><td>#{r.pr_number}</td><td><StatusBadge s={r.status} /></td>
                <td><DecisionBadge d={r.decision} /></td><td>{r.validated_count ?? "—"}</td><td>{r.duration_seconds ? `${r.duration_seconds}s` : "—"}</td><td>{fmtTime(r.created_at)}</td></tr>))}</tbody>
          </table>
        </Card>
      )}
    </div>
  );
}

function ScenarioDetail({ sc, result, view, simOk, onRun, onOverridden }: {
  sc: Scenario; result?: Result; view?: View; simOk: boolean; onRun: () => void; onOverridden: (r: Run) => void;
}) {
  const { api } = useStore();
  const [user, setUser] = useState("");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const run = result?.run;
  const check = view?.check;
  const failed = check?.conclusion === "failure";

  const override = async () => {
    if (!run) return;
    setBusy(true); setErr("");
    try { onOverridden(await api.override(run.id, { user, reason, approve: true })); }
    catch (e) { setErr((e as Error).message); }
    setBusy(false);
  };

  return (
    <>
      <Card title={<>{sc.title} <span className="muted small">· {sc.name}</span></>}
        actions={simOk && <button className="btn primary" onClick={onRun} disabled={result?.busy}>{result?.busy ? <><Spinner /> Running</> : run ? "↻ Run again" : "▶ Run this PR"}</button>}>
        <div className="chips">
          <span className="muted small">Expected</span><DecisionBadge d={sc.expected} />
          {view?.decision && <><span className="muted small">Actual</span><DecisionBadge d={view.decision} /></>}
          {view?.status && <StatusBadge s={view.status} />}
          {run?.duration_seconds !== undefined && <Badge>{run.duration_seconds}s</Badge>}
          {run && <code className="muted small">{run.id}</code>}
          {result?.recorded && <Badge>recorded</Badge>}
        </div>
        {result?.error && <Notice tone="bad">{result.error}</Notice>}
        {(view?.trail?.length || run?.status === "running") ? <Pipeline mode="pr" trail={view?.trail} step={run?.step} status={run?.status} /> : null}
        {!view?.decision && !result?.busy && <Empty>{simOk ? "Not run yet. Press “Run this PR”." : "No recorded result."}</Empty>}
      </Card>

      <div className="grid-2">
        <Card title="Changed files">
          {Object.entries(sc.files).map(([path, code]) => (
            <div key={path}>
              <h5><code>{path}</code></h5>
              <Code code={code} />
            </div>
          ))}
          {Object.keys(sc.files).length === 0 && <Empty>File contents not available.</Empty>}
        </Card>

        <Card title="What GitHub receives">
          {!check ? <Empty>Run the scenario to see the check run and review.</Empty> : (
            <div className="gh">
              <div className={`gh-check ${check.conclusion ?? "pending"}`}>
                <span className="gh-icon">{check.conclusion === "success" ? "✓" : check.conclusion === "failure" ? "✗" : check.conclusion === "neutral" ? "!" : "•"}</span>
                <div>
                  <b>CodeGuardian AI</b> <span className="muted">check run · {check.conclusion ?? check.status ?? "in progress"}</span>
                  <div>{check.title}</div>
                </div>
              </div>
              {failed && <div className="gh-merge">⛔ Merging is blocked: the required check “CodeGuardian AI” failed (branch protection)</div>}
              {check.annotations && check.annotations.length > 0 && (
                <>
                  <h5>Line annotations ({check.annotations.length})</h5>
                  {check.annotations.map((a, i) => (
                    <div key={i} className={`gh-ann ${a.annotation_level}`}>
                      <div><code>{a.path}:{a.start_line}</code> <b>{a.title}</b></div>
                      <div className="small pre">{a.message}</div>
                    </div>
                  ))}
                </>
              )}
              {view?.review && (
                <>
                  <h5>Review: <Badge tone={view.review.event === "APPROVE" ? "good" : view.review.event === "REQUEST_CHANGES" ? "bad" : "neutral"}>{view.review.event}</Badge></h5>
                  <div className="gh-review"><Markdown text={view.review.body ?? ""} /></div>
                </>
              )}
              {view?.comments.map((c, i) => (
                <div key={i}><h5>Comment</h5><div className="gh-review"><Markdown text={c.body ?? ""} /></div></div>
              ))}
            </div>
          )}
          {simOk && run?.status === "awaiting_review" && (
            <div className="override">
              <h5>Human override</h5>
              <p className="muted small">The graph is paused at <code>human_review</code> (LangGraph interrupt). An authorised reviewer can approve with a reason, which is recorded in memory and posted to the PR.</p>
              <div className="form-row">
                <label>Reviewer<input value={user} onChange={(e) => setUser(e.target.value)} placeholder="e.g. security-lead" /></label>
                <label className="grow">Reason (≥ 10 characters)<input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="hotfix approved by security, ticket SEC-123" /></label>
              </div>
              <button className="btn warn" disabled={busy || !user.trim() || reason.trim().length < 10} onClick={override}>{busy ? <Spinner /> : null} Approve with override</button>
              {err && <Notice tone="bad">{err}</Notice>}
            </div>
          )}
          {run?.status === "overridden" && <Notice tone="info">Overridden by <b>{run.override?.user}</b>: {run.override?.reason}</Notice>}
        </Card>
      </div>
    </>
  );
}
