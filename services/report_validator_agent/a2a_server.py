"""A2A endpoint for the Report Validation Agent. Run: uvicorn services.report_validator_agent.a2a_server:app --port 8004"""
from common.a2a import build_agent_app
from common.logging import setup_logging
from services.report_validator_agent import agent

setup_logging(agent.NAME)
app = build_agent_app(
    name=agent.NAME,
    description="Independently checks that a report is complete, consistent and real.",
    default_port=8004,
    callers={"orchestrator"},
    skills={
        "validate_report": ("Check a report against the repository", agent.validate_report),
    },
)
