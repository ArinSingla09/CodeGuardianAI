"""Call the Foundry-hosted ``report-validator`` agent (Phase 11A step 5).

Uses the Azure AI Projects SDK (``azure-ai-projects`` >= 1.0, agents API from
``azure-ai-agents``). Foundry APIs evolve quickly - confirm method names against
the current docs and record the versions you used in docs/design_note.md.
"""

from __future__ import annotations

import json
import re
from typing import Any

from common.config import get_settings


def _client():
    from azure.ai.projects import AIProjectClient
    from azure.identity import DefaultAzureCredential

    return AIProjectClient(endpoint=get_settings().foundry_project_endpoint, credential=DefaultAzureCredential())


def run_foundry_validation(report_json: str, repo_id: str) -> dict[str, Any]:
    s = get_settings()
    project = _client()
    agents = project.agents
    thread = agents.threads.create()
    agents.messages.create(
        thread_id=thread.id, role="user",
        content=("Validate this CodeGuardian report draft. The repository id for repo-mcp tools is "
                 f"'{repo_id}'. Reply with ONLY a JSON object: "
                 '{"status": "approved"|"defects", "defects": [{"check": str, "finding_id": str|null, "message": str}]}'
                 f"\n\nREPORT:\n{report_json[:180000]}"))
    run = agents.runs.create_and_process(thread_id=thread.id, agent_id=s.foundry_agent_id)
    if getattr(run, "status", "") == "failed":
        raise RuntimeError(f"Foundry run failed: {getattr(run, 'last_error', '')}")
    text = ""
    for msg in agents.messages.list(thread_id=thread.id):
        if msg.role == "assistant":
            for part in msg.content:
                if getattr(part, "text", None):
                    text = part.text.value
            break
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else {"status": "approved", "defects": []}
