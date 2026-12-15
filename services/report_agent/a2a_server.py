"""Report Generator Agent as an A2A service."""

from common.a2a import create_a2a_app
from services.report_agent.agent import build_report, finalize_report

HANDLERS = {"build_report": build_report, "finalize_report": finalize_report}

app = create_a2a_app(
    "report-agent",
    "Groups, deduplicates and explains validated findings; builds HTML, PDF and JSON reports.",
    HANDLERS,
    {"build_report": "Build a report draft from validated findings (optionally correcting listed defects).",
     "finalize_report": "Re-render an approved report with the validation record and gate result attached."},
)
