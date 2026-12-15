import { useState } from "react";
import { Dot, Spinner } from "./components/ui";
import { useStore, type Page } from "./store";
import Overview from "./pages/Overview";
import Health from "./pages/Health";
import ScanRunner from "./pages/ScanRunner";
import ReportExplorer from "./pages/ReportExplorer";
import PrGate from "./pages/PrGate";
import Evaluation from "./pages/Evaluation";
import History from "./pages/History";

const NAV: { page: Page; label: string; icon: string }[] = [
  { page: "overview", label: "Overview", icon: "◎" },
  { page: "health", label: "System health", icon: "♥" },
  { page: "scan", label: "Run a scan", icon: "▶" },
  { page: "report", label: "Report explorer", icon: "▤" },
  { page: "pr", label: "PR security gate", icon: "⛊" },
  { page: "evaluation", label: "Evaluation", icon: "✓" },
  { page: "history", label: "Scan history", icon: "↺" },
];

export default function App() {
  const { route, go, mode, status } = useStore();
  const [settingsOpen, setSettingsOpen] = useState(false);
  const up = status?.services.filter((s) => s.status === "up").length ?? 0;
  const total = status?.services.length ?? 0;

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand" onClick={() => go("overview")}>
          <svg viewBox="0 0 32 32" width="30" height="30" aria-hidden><path d="M16 2 4 7v8c0 7.2 5 13.2 12 15 7-1.8 12-7.8 12-15V7L16 2z" fill="#6366f1" /><path d="m11 16 3.5 3.5L21.5 12" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
          <div>
            <div className="brand-name">CodeGuardian AI</div>
            <div className="brand-sub">Agentic code security</div>
          </div>
        </div>
        <nav>
          {NAV.map((n) => (
            <button key={n.page} className={`nav-item ${route.page === n.page ? "active" : ""}`} onClick={() => go(n.page)}>
              <span className="nav-icon">{n.icon}</span>{n.label}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <button className="conn" onClick={() => setSettingsOpen(true)} title="Connection settings">
            {mode === "checking" ? <Spinner /> : <Dot ok={mode === "live"} pulse={mode === "live"} />}
            <div>
              <div className="conn-title">{mode === "live" ? "Live API" : mode === "checking" ? "Connecting…" : "Snapshot mode"}</div>
              <div className="conn-sub">{mode === "live" ? `${up}/${total} services up · ${status?.topology}` : mode === "snapshot" ? "recorded results · click to connect" : ""}</div>
            </div>
          </button>
        </div>
      </aside>
      <main className="content">
        {route.page === "overview" && <Overview />}
        {route.page === "health" && <Health />}
        {route.page === "scan" && <ScanRunner />}
        {route.page === "report" && <ReportExplorer scanId={route.arg} />}
        {route.page === "pr" && <PrGate scanId={route.arg} />}
        {route.page === "evaluation" && <Evaluation />}
        {route.page === "history" && <History />}
      </main>
      {settingsOpen && <SettingsModal onClose={() => setSettingsOpen(false)} />}
    </div>
  );
}

function SettingsModal({ onClose }: { onClose: () => void }) {
  const { settings, setSettings, refreshStatus, mode, statusError } = useStore();
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl);
  const [apiKey, setApiKey] = useState(settings.apiKey);
  const [busy, setBusy] = useState(false);

  const save = async () => {
    setBusy(true);
    setSettings({ baseUrl: baseUrl.trim(), apiKey: apiKey.trim() });
    setTimeout(async () => { await refreshStatus(); setBusy(false); }, 50);
  };

  return (
    <div className="modal-back" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h3>Connect to the orchestrator</h3>
        <p className="muted">Leave the URL empty when the dashboard is served by the orchestrator (<code>/ui</code>) or by <code>npm run dev</code>.
          For Azure, use the orchestrator's HTTPS address and the <code>API_KEY</code> from Key Vault; that address must also be listed in <code>CORS_ORIGINS</code>.</p>
        <label>Orchestrator URL<input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://ca-orchestrator.<region>.azurecontainerapps.io" /></label>
        <label>API key<input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="x-api-key (empty for local development)" /></label>
        <div className="modal-status">
          {busy ? <><Spinner /> testing…</> : mode === "live" ? <span className="good-text">● Connected</span> : <span className="bad-text">● Not connected{statusError ? `: ${statusError}` : ""}</span>}
        </div>
        <div className="modal-actions">
          <button className="btn" onClick={onClose}>Close</button>
          <button className="btn primary" onClick={save} disabled={busy}>Save &amp; test</button>
        </div>
      </div>
    </div>
  );
}
