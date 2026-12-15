import type { GithubCall, Report, Run, Scenario, SystemStatus } from "./types";

export interface Settings { baseUrl: string; apiKey: string }

const KEY = "codeguardian.settings";

export function loadSettings(): Settings {
  try {
    const s = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    return { baseUrl: s.baseUrl ?? "", apiKey: s.apiKey ?? "" };
  } catch {
    return { baseUrl: "", apiKey: "" };
  }
}

export function saveSettings(s: Settings) {
  localStorage.setItem(KEY, JSON.stringify(s));
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

export class Api {
  constructor(private s: Settings) {}

  url(path: string) {
    return this.s.baseUrl.replace(/\/+$/, "") + path;
  }

  async req<T>(path: string, init: RequestInit & { timeoutMs?: number } = {}): Promise<T> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), init.timeoutMs ?? 20000);
    const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
    if (this.s.apiKey) headers["x-api-key"] = this.s.apiKey;
    if (init.body) headers["content-type"] = "application/json";
    try {
      const resp = await fetch(this.url(path), { ...init, headers, signal: ctrl.signal });
      if (!resp.ok) {
        let detail = resp.statusText;
        try {
          const body = await resp.json();
          detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail ?? body);
        } catch { /* not JSON */ }
        throw new ApiError(resp.status, `${resp.status}: ${detail}`);
      }
      return (await resp.json()) as T;
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError(0, (e as Error).name === "AbortError" ? "request timed out" : "orchestrator unreachable");
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this.req<{ status: string }>("/health", { timeoutMs: 3000 }); }
  status() { return this.req<SystemStatus>("/dashboard/status"); }
  tools() { return this.req<Record<string, { name: string; description: string }[] | { error: string }>>("/dashboard/tools", { timeoutMs: 30000 }); }
  scans(limit = 50) { return this.req<Run[]>(`/dashboard/scans?limit=${limit}`); }
  scan(id: string) { return this.req<Run>(`/scans/${encodeURIComponent(id)}`); }
  report(id: string) { return this.req<Report>(`/scans/${encodeURIComponent(id)}/report.json`); }
  token(id: string) { return this.req<{ token: string }>(`/dashboard/scans/${encodeURIComponent(id)}/token`); }
  startScan(body: { repo: string; ref?: string; mode: "full"; force_report_defect?: boolean }) {
    return this.req<{ scan_id: string }>("/scans", { method: "POST", body: JSON.stringify(body) });
  }
  feedback(body: { repository: string; fingerprint: string; decision: string; user: string; reason: string }) {
    return this.req<Record<string, unknown>>("/feedback", { method: "POST", body: JSON.stringify(body) });
  }
  override(id: string, body: { user: string; reason: string; approve: boolean }) {
    return this.req<Run>(`/scans/${encodeURIComponent(id)}/override`, { method: "POST", body: JSON.stringify(body), timeoutMs: 60000 });
  }
  scenarios() { return this.req<Scenario[]>("/dashboard/scenarios"); }
  simulate(scenario: string) {
    return this.req<{ scan_id: string; pr_number: number }>("/dashboard/pr-simulations", { method: "POST", body: JSON.stringify({ scenario }) });
  }
  github(pr: number) { return this.req<{ calls: GithubCall[] }>(`/dashboard/pr-simulations/${pr}/github`); }

  async reportLink(id: string, fmt: "html" | "pdf" | "json") {
    const { token } = await this.token(id);
    return this.url(`/scans/${encodeURIComponent(id)}/report.${fmt}?token=${token}`);
  }
}

export const isFinal = (r?: Run | null) =>
  !!r && ["completed", "failed", "awaiting_review", "overridden", "blocked"].includes(r.status) && r.duration_seconds !== undefined;

export async function poll(api: Api, id: string, onUpdate: (r: Run) => void, stop: () => boolean, everyMs = 900): Promise<Run> {
  for (;;) {
    const run = await api.scan(id).catch(() => null);
    if (run) onUpdate(run);
    if ((run && isFinal(run)) || stop()) return run as Run;
    await new Promise((r) => setTimeout(r, everyMs));
  }
}
