"""Code Validation Agent as an A2A service."""

from common.a2a import create_a2a_app
from services.validator_agent.agent import validate_findings

HANDLERS = {"validate_findings": validate_findings}

app = create_a2a_app(
    "validator-agent",
    "Confirms or rejects candidate findings by reading surrounding code; reduces false positives; assigns final severity.",
    HANDLERS,
    {"validate_findings": "Validate candidate findings; returns validated, rejected and suppressed lists."},
)
