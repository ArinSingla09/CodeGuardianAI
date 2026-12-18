"""A2A endpoint for the Code Validation Agent. Run: uvicorn services.validator_agent.a2a_server:app --port 8002"""
from common.a2a import build_agent_app
from common.logging import setup_logging
from services.validator_agent import agent

setup_logging(agent.NAME)
app = build_agent_app(
    name=agent.NAME,
    description="Confirms or rejects each candidate finding and sets its final severity.",
    default_port=8002,
    callers={"orchestrator", "maf-track"},
    skills={
        "validate_findings": ("Re-check candidate findings against the code", agent.validate_findings),
    },
)
