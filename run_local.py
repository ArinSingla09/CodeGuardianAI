"""Start every service on this machine without Docker.

    python run_local.py                 # http://localhost:8000
    python run_local.py --offset 1000   # all ports shifted, used by the tests

Uses .env when present. With no Azure settings it runs in offline mode.
"""
from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
SERVICES = {  # name: (module, port, setting that points at it)
    "repo-mcp": ("mcp_servers.repo_mcp.server", 8101, "REPO_MCP_URL"),
    "analysis-mcp": ("mcp_servers.analysis_mcp.server", 8102, "ANALYSIS_MCP_URL"),
    "github-mcp": ("mcp_servers.github_mcp.server", 8103, "GITHUB_MCP_URL"),
    "scanner-agent": ("services.scanner_agent.a2a_server", 8001, "SCANNER_A2A_URL"),
    "validator-agent": ("services.validator_agent.a2a_server", 8002, "VALIDATOR_A2A_URL"),
    "report-agent": ("services.report_agent.a2a_server", 8003, "REPORT_A2A_URL"),
    "report-validator-agent": ("services.report_validator_agent.a2a_server", 8004, "REPORT_VALIDATOR_A2A_URL"),
    "pr-gate-agent": ("services.pr_gate_agent.a2a_server", 8005, "PRGATE_A2A_URL"),
    "orchestrator": ("services.orchestrator.main", 8000, "PUBLIC_URL"),
}


class Stack:
    def __init__(self, offset: int = 0, env: dict | None = None):
        self.offset, self.procs, self.logs = offset, {}, ROOT / ".data" / f"logs-{offset}"
        self.env = {**os.environ, "PYTHONUTF8": "1", "PYTHONWARNINGS": "ignore", **(env or {})}
        for name, (_, port, key) in SERVICES.items():
            url = f"http://127.0.0.1:{port + offset}"
            self.env[key] = url + ("/mcp" if name.endswith("-mcp") else "")

    def url(self, name: str = "orchestrator") -> str:
        return f"http://127.0.0.1:{SERVICES[name][1] + self.offset}"

    def start_one(self, name: str) -> None:
        module, port, _ = SERVICES[name]
        self.logs.mkdir(parents=True, exist_ok=True)
        env = {**self.env, "SELF_A2A_URL": self.url(name)}
        with open(self.logs / f"{name}.log", "ab") as out:
            self.procs[name] = subprocess.Popen(
                [sys.executable, "-m", "uvicorn", f"{module}:app", "--host", "127.0.0.1",
                 "--port", str(port + self.offset), "--log-level", "warning"],
                cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT)

    def stop_one(self, name: str) -> None:
        p = self.procs.pop(name, None)
        if p:
            p.terminate()
            p.wait(10)

    def wait(self, timeout: float = 90) -> None:
        end = time.time() + timeout
        for name in list(self.procs):
            while True:
                try:
                    urllib.request.urlopen(self.url(name) + "/health", timeout=2).read()
                    break
                except OSError:
                    if self.procs[name].poll() is not None or time.time() > end:
                        tail = (self.logs / f"{name}.log").read_text("utf-8", errors="replace")[-1500:]
                        raise RuntimeError(f"{name} did not start:\n{tail}") from None
                    time.sleep(0.3)

    def start(self) -> Stack:
        for name in SERVICES:
            with socket.socket() as probe:
                probe.settimeout(0.5)
                port = SERVICES[name][1] + self.offset
                if probe.connect_ex(("127.0.0.1", port)) == 0:
                    raise SystemExit(f"Port {port} is already in use by another program. "
                                     f"Try: python run_local.py --offset {self.offset + 1000}")
        for name in SERVICES:
            self.start_one(name)
        self.wait()
        return self

    def stop(self) -> None:
        for name in list(self.procs):
            self.stop_one(name)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--offset", type=int, default=0)
    args = ap.parse_args()
    stack = Stack(args.offset)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("Starting 9 services...")
    try:
        stack.start()
        print(f"Ready: {stack.url()}\nLogs:  {stack.logs}\nPress Ctrl+C to stop.")
        while all(p.poll() is None for p in stack.procs.values()):
            time.sleep(1)
        print("A service stopped unexpectedly. Check the logs.")
    except KeyboardInterrupt:
        pass
    finally:
        stack.stop()


if __name__ == "__main__":
    main()
