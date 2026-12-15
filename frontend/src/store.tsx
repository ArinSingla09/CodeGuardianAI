import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { Api, loadSettings, saveSettings, type Settings } from "./api";
import snapshotData from "./data/snapshot.json";
import type { Snapshot, SystemStatus } from "./types";

export type Mode = "checking" | "live" | "snapshot";
export type Page = "overview" | "health" | "scan" | "report" | "pr" | "evaluation" | "history";

interface Route { page: Page; arg?: string }

interface Store {
  settings: Settings;
  setSettings: (s: Settings) => void;
  api: Api;
  mode: Mode;
  status: SystemStatus | null;
  statusError: string;
  refreshStatus: () => Promise<void>;
  snapshot: Snapshot;
  route: Route;
  go: (page: Page, arg?: string) => void;
}

const Ctx = createContext<Store | null>(null);
const PAGES: Page[] = ["overview", "health", "scan", "report", "pr", "evaluation", "history"];

function parseHash(): Route {
  const [page, ...rest] = window.location.hash.replace(/^#\/?/, "").split("/");
  return { page: (PAGES.includes(page as Page) ? page : "overview") as Page, arg: rest.length ? decodeURIComponent(rest.join("/")) : undefined };
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const [settings, setSettingsState] = useState<Settings>(loadSettings);
  const api = useMemo(() => new Api(settings), [settings]);
  const [mode, setMode] = useState<Mode>("checking");
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [statusError, setStatusError] = useState("");
  const [route, setRoute] = useState<Route>(parseHash);

  useEffect(() => {
    const on = () => setRoute(parseHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);

  const refreshStatus = useCallback(async () => {
    try {
      await api.health();
    } catch {
      setMode("snapshot");
      setStatus(null);
      setStatusError("orchestrator unreachable");
      return;
    }
    try {
      setStatus(await api.status());
      setStatusError("");
      setMode("live");
    } catch (e) {
      setMode("snapshot");
      setStatus(null);
      setStatusError((e as Error).message);
    }
  }, [api]);

  useEffect(() => {
    setMode("checking");
    void refreshStatus();
  }, [refreshStatus]);

  const setSettings = (s: Settings) => {
    saveSettings(s);
    setSettingsState(s);
  };
  const go = (page: Page, arg?: string) => {
    window.location.hash = `#/${page}${arg ? "/" + encodeURIComponent(arg) : ""}`;
    window.scrollTo({ top: 0 });
  };

  return (
    <Ctx.Provider value={{ settings, setSettings, api, mode, status, statusError, refreshStatus,
      snapshot: snapshotData as unknown as Snapshot, route, go }}>
      {children}
    </Ctx.Provider>
  );
}

export function useStore(): Store {
  const s = useContext(Ctx);
  if (!s) throw new Error("StoreProvider missing");
  return s;
}
