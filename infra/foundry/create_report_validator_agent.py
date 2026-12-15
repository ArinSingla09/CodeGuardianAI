"""Phase 11A: create the `report-validator` agent in Foundry Agent Service.

Prerequisites: a Foundry project (Azure AI Foundry portal > Create project) with a
model deployment (or a connection to the Azure OpenAI resource), and
`pip install azure-ai-projects azure-identity`.

    export FOUNDRY_PROJECT_ENDPOINT="https://<resource>.services.ai.azure.com/api/projects/<project>"
    export FOUNDRY_MODEL_DEPLOYMENT=chat
    export REPO_MCP_PUBLIC_URL=https://<repo-mcp-url>/mcp     # optional: MCP tool for path/line checks
    python infra/foundry/create_report_validator_agent.py

Note: Foundry Agent Service calls MCP servers from Microsoft's network, so an MCP
tool needs a URL Foundry can reach (repo-mcp has internal ingress by default;
expose it temporarily with external ingress + an allow-listed IP restriction, or
skip the MCP tool - CodeGuardian's mechanical checks already verify paths and
lines in Python). Prints the agent id -> set FOUNDRY_AGENT_ID and
REPORT_VALIDATOR_MODE=foundry. APIs evolve: confirm against the current docs.
"""

from __future__ import annotations

import os
from pathlib import Path

from azure.ai.projects import AIProjectClient
from azure.identity import DefaultAzureCredential

INSTRUCTIONS = (Path(__file__).resolve().parents[2] / "services" / "report_validator_agent" / "foundry_instructions.md").read_text("utf-8")


def main() -> None:
    project = AIProjectClient(endpoint=os.environ["FOUNDRY_PROJECT_ENDPOINT"], credential=DefaultAzureCredential())
    tools = []
    mcp_url = os.getenv("REPO_MCP_PUBLIC_URL")
    if mcp_url:
        from azure.ai.agents.models import McpTool

        mcp = McpTool(server_label="repo_mcp", server_url=mcp_url, allowed_tools=["get_file_info", "read_file"])
        mcp.set_approval_mode("never")
        tools = mcp.definitions
    agent = project.agents.create_agent(
        model=os.getenv("FOUNDRY_MODEL_DEPLOYMENT", "chat"),
        name="report-validator",
        instructions=INSTRUCTIONS,
        tools=tools,
        temperature=0,
    )
    print(f"Created agent report-validator: {agent.id}")
    print(f"export FOUNDRY_AGENT_ID={agent.id} REPORT_VALIDATOR_MODE=foundry")


if __name__ == "__main__":
    main()
