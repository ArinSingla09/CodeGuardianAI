import { useEffect, useState } from "react";
import { Badge, Card, Dot, Empty, Notice, Spinner, fmtTime } from "../components/ui";
import { useStore } from "../store";
import type { ServiceStatus } from "../types";

type Tools = Record<string, { name: string; description: string }[] | { error: string }>;

export default function Health() {
  const { mode, status, refreshStatus, api } = useStore();
  const [busy, setBusy] = useState(false);
  const [tools, setTools] = useState<Tools | null>(null);
  const [toolsBusy, setToolsBusy] = useState(false);
  const [toolsErr, setToolsErr] = useState("");

  useEffect(() => {
    if (mode !== "live") return;
    const t = setInterval(() => void refreshStatus(), 15000);
    return () => clearInterval(t);
  }, [mode, refreshStatus]);

  const refresh = async () => { setBusy(true); await refreshStatus(); setBusy(false); };
  const loadTools = async () => {
    setToolsBusy(true); setToolsErr("");
    try { setTools(await api.tools()); } catch (e) { setToolsErr((e as Error).message); }
    setToolsBusy(false);
  };

  if (mode !== "live" || !status) {
    return (
      <div className="page">
        <h2>System health</h2>
        <Notice tone="warn">Live health needs the orchestrator API. This page probes every agent's A2A agent card, every MCP server and each Azure integration, so it only works when connected.</Notice>
        <Card title="What this page checks">
          <ul className="plain">
            <li><b>5 A2A agents</b>: fetches <code>/.well-known/agent-card.json</code> and <code>/health</code>; lists the advertised skills</li>
            <li><b>3 MCP servers</b> (repo, analysis, GitHub): health probe and live tool discovery over the MCP protocol</li>
            <li><b>Azure integrations</b>: OpenAI, AI Search, Cosmos DB, Blob, Foundry, App Insights, GitHub App</li>
            <li><b>Static analysers</b>: Bandit, Ruff, Semgrep, Gitleaks, pip-audit</li>
          </ul>
        </Card>
      </div>
    );
  }

  const groups: [string, ServiceStatus[]][] = [
    ["Orchestrator", status.services.filter((s) => s.kind === "api")],
    ["A2A agents", status.services.filter((s) => s.kind === "agent")],
    ["MCP tool servers", status.services.filter((s) => s.kind === "mcp")],
  ];
  const down = status.services.filter((s) => s.status !== "up");

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h2>System health</h2>
          <p className="muted">Topology <b>{status.topology}</b> · checked {fmtTime(status.time)} · refreshes every 15 s</p>
        </div>
        <button className="btn" onClick={refresh} disabled={busy}>{busy ? <Spinner /> : "↻"} Refresh</button>
      </div>
      {down.length === 0
        ? <Notice tone="good">All {status.services.length} services are healthy.</Notice>
        : <Notice tone="bad">{down.length} service(s) unhealthy: {down.map((d) => d.name).join(", ")}</Notice>}
      {status.topology === "single-process" && (
        <Notice tone="info">The agents and MCP servers run inside this process: <code>*_A2A_URL</code> and <code>*_MCP_URL</code> are empty.
          The same A2A and MCP code paths are used either way; with docker compose or on Azure each one becomes its own container and is probed over HTTP.</Notice>
      )}

      {groups.map(([title, list]) => (
        <div key={title}>
          <h4 className="group-title">{title}</h4>
          <div className="svc-grid">
            {list.map((s) => (
              <div key={s.id} className={`svc ${s.status}`}>
                <div className="svc-head">
                  <Dot ok={s.status === "up"} />
                  <b>{s.name}</b>
                  <Badge tone="info">{s.protocol}</Badge>
                </div>
                <div className="svc-meta">
                  <span>{s.transport === "http" ? s.url : "in-process"}</span>
                  {s.latency_ms !== null && <span>{s.latency_ms} ms</span>}
                </div>
                {s.detail && <div className="bad-text small">{s.detail}</div>}
                {s.card && (
                  <details>
                    <summary>Agent card · {s.card.skills.length} skill(s) · A2A v{s.card.protocolVersion}</summary>
                    <p className="muted small">{s.card.description}</p>
                    <ul className="plain small">{s.card.skills.map((k) => <li key={k.id}><code>{k.id}</code> {k.description}</li>)}</ul>
                  </details>
                )}
              </div>
            ))}
          </div>
        </div>
      ))}

      <div className="grid-2">
        <Card title="Azure & external integrations">
          <table className="table">
            <tbody>
              {status.integrations.map((i) => (
                <tr key={i.id}>
                  <td><Dot ok={i.configured ? true : null} /> {i.name}</td>
                  <td>{i.configured ? <Badge tone="good">connected</Badge> : <Badge>local fallback</Badge>}</td>
                  <td className="muted">{i.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Configuration">
          <table className="table kv">
            <tbody>
              {Object.entries(status.config).map(([k, v]) => <tr key={k}><td>{k}</td><td><code>{String(v)}</code></td></tr>)}
            </tbody>
          </table>
          {status.analysers.length > 0 && (
            <>
              <h5>Static analysers on this host</h5>
              <div className="chips">
                {status.analysers.map((a) => <Badge key={a.name} tone={a.available ? "good" : "neutral"} title={a.available ? "installed" : "not installed here (installed in the analysis-mcp image)"}>{a.available ? "✓" : "–"} {a.name}</Badge>)}
              </div>
            </>
          )}
        </Card>
      </div>

      <Card title="MCP tool catalogue" actions={<button className="btn" onClick={loadTools} disabled={toolsBusy}>{toolsBusy ? <Spinner /> : null} Discover tools over MCP</button>}>
        {toolsErr && <Notice tone="bad">{toolsErr}</Notice>}
        {!tools ? <Empty>Calls <code>list_tools</code> on each MCP server and shows what the agents are allowed to use.</Empty> : (
          <div className="grid-3">
            {Object.entries(tools).map(([server, list]) => (
              <div key={server}>
                <h5>{server}</h5>
                {"error" in list ? <span className="bad-text">{list.error}</span> : (
                  <ul className="plain small">{list.map((t) => <li key={t.name}><code>{t.name}</code><div className="muted">{(t.description ?? "").split("\n")[0]}</div></li>)}</ul>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}
