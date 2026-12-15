"""PR Gate Agent as an A2A service."""

from common.a2a import create_a2a_app
from services.pr_gate_agent.agent import decide_pr, publish_override, publish_result

HANDLERS = {"decide_pr": decide_pr, "publish_result": publish_result, "publish_override": publish_override}

app = create_a2a_app(
    "pr-gate-agent",
    "Applies the deterministic PR gate policy and posts check-run and review results to GitHub.",
    HANDLERS,
    {"decide_pr": "Decide BLOCK / APPROVE_WITH_WARNINGS / APPROVE from validated findings.",
     "publish_result": "Publish the decision as a GitHub check run, review and summary.",
     "publish_override": "Publish a recorded human override of a blocked PR."},
)
