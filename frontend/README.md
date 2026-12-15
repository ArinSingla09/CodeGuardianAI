# CodeGuardian AI: review dashboard

React 19 + TypeScript + Vite. No UI framework; all styles are in `src/styles.css`.

```bash
npm install
npm run dev          # http://localhost:5173, proxies /scans /dashboard /feedback /health to :8000 (CG_API overrides)
npm run build        # dist/, served by the orchestrator at /ui
npm run sync-data    # refresh src/data/snapshot.json + public/ from evaluation/ results
```

| Page | Live data | Snapshot fallback |
|---|---|---|
| Overview | service count | evaluation KPIs, architecture |
| System health | `/dashboard/status`, `/dashboard/tools` | explanation only |
| Run a scan | `POST /scans`, polls `/scans/{id}` (trail = LangGraph path) | disabled |
| Report explorer | `/scans/{id}/report.json`, `POST /feedback` | `sample_report` |
| PR security gate | `/dashboard/pr-simulations`, `/scans/{id}/override` | `pr_offline` |
| Evaluation | snapshot (measured offline) | same |
| Scan history | `/dashboard/scans` | recorded runs |

Settings (orchestrator URL and API key) are stored in `localStorage`. Use the connection button at the bottom of the sidebar.
