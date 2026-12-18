"""A2A endpoint for the Repo Scanner Agent. Run: uvicorn services.scanner_agent.a2a_server:app --port 8001"""
from common.a2a import build_agent_app
from common.logging import setup_logging
from services.scanner_agent import agent

setup_logging(agent.NAME)
app = build_agent_app(
    name=agent.NAME,
    description="Finds vulnerabilities, bugs, errors and code smells with static analysis plus LLM review.",
    default_port=8001,
    callers={"orchestrator", "maf-track"},
    skills={
        "scan_files": ("Scan a list of files in a workspace", agent.scan_files),
        "scan_diff": ("Scan the changed files of a pull request", agent.scan_diff),
    },
)
