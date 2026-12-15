"""Scanner agent as an A2A service (agent card + JSON-RPC)."""

from common.a2a import create_a2a_app
from services.scanner_agent.agent import scan_diff, scan_files

HANDLERS = {"scan_files": scan_files, "scan_diff": scan_diff}

app = create_a2a_app(
    "scanner-agent",
    "Finds vulnerabilities, bugs, code smells and errors by combining static analysis with LLM reasoning and RAG.",
    HANDLERS,
    {"scan_files": "Scan a repository or a list of files and return candidate findings (Finding JSON).",
     "scan_diff": "Scan the changed (and affected) files of a pull request."},
)
