"""A2A endpoint for the PR Gate Agent. Run: uvicorn services.pr_gate_agent.a2a_server:app --port 8005"""
from common.a2a import build_agent_app
from common.logging import setup_logging
from services.pr_gate_agent import agent

setup_logging(agent.NAME)
app = build_agent_app(
    name=agent.NAME,
    description="Applies the gate policy and publishes the result to GitHub.",
    default_port=8005,
    callers={"orchestrator", "maf-track"},
    skills={
        "decide_pr": ("Apply the deterministic gate policy", agent.decide_pr),
        "publish_result": ("Post the check run and review", agent.publish_result),
    },
)
