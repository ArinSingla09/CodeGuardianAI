"""A2A endpoint for the Report Generator Agent. Run: uvicorn services.report_agent.a2a_server:app --port 8003"""
from common.a2a import build_agent_app
from common.logging import setup_logging
from services.report_agent import agent

setup_logging(agent.NAME)
app = build_agent_app(
    name=agent.NAME,
    description="Builds the report and renders it to HTML, PDF and JSON.",
    default_port=8003,
    callers={"orchestrator"},
    skills={
        "build_report": ("Build the report model from validated findings", agent.build_report),
        "render_report": ("Render and store an approved report", agent.render_report),
    },
)
