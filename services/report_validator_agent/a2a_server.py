"""Report Validation Agent as an A2A service."""

from common.a2a import create_a2a_app
from services.report_validator_agent.agent import validate_report

HANDLERS = {"validate_report": validate_report}

app = create_a2a_app(
    "report-validator-agent",
    "Independently checks a report draft: evidence, paths and lines exist, severities consistent, summary matches details.",
    HANDLERS,
    {"validate_report": "Validate a report draft; returns approved or a list of defects."},
)
