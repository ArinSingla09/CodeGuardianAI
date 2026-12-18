"""Create or update the report validation agent in Microsoft Foundry.

    python infra/create_foundry_agent.py            # uses FOUNDRY_PROJECT_ENDPOINT and CHAT_DEPLOYMENT
    python infra/create_foundry_agent.py --show     # print the definition, change nothing

Each run adds a version. report-validator-agent calls it by name (FOUNDRY_AGENT_ID) and stays the A2A
endpoint. The mechanical checks stay in that service: repo-mcp has internal ingress only, so a hosted
agent cannot reach it. Give --mcp-url to attach an MCP server that Foundry can reach.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from azure.ai.projects import AIProjectClient  # noqa: E402
from azure.ai.projects.models import (  # noqa: E402
    MCPTool,
    PromptAgentDefinition,
    PromptAgentDefinitionTextOptions,
    TextResponseFormatJsonSchema,
)

from common.config import azure_credential, settings  # noqa: E402
from services.report_validator_agent.agent import INSTRUCTIONS  # noqa: E402

SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["issues"],
    "properties": {"issues": {"type": "array", "items": {
        "type": "object", "additionalProperties": False, "required": ["finding_id", "problem"],
        "properties": {"finding_id": {"type": "string"}, "problem": {"type": "string"}}}}},
}


def definition(model: str, mcp_url: str = "") -> PromptAgentDefinition:
    tools = [MCPTool(server_label="repo", server_url=mcp_url, require_approval="never",
                     allowed_tools=["read_file", "list_files"])] if mcp_url else None
    return PromptAgentDefinition(
        model=model, instructions=INSTRUCTIONS, tools=tools,
        text=PromptAgentDefinitionTextOptions(format=TextResponseFormatJsonSchema(
            name="judgement", schema=SCHEMA, strict=True)))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--mcp-url", default="")
    a, s = ap.parse_args(), settings()
    d = definition(s.CHAT_DEPLOYMENT, a.mcp_url)
    if a.show:
        print(json.dumps(d.as_dict(), indent=2))
        return
    if not s.FOUNDRY_PROJECT_ENDPOINT:
        sys.exit("Set FOUNDRY_PROJECT_ENDPOINT first. It is on the overview page of the Foundry project.")
    with AIProjectClient(endpoint=s.FOUNDRY_PROJECT_ENDPOINT, credential=azure_credential()) as project:
        v = project.agents.create_version(agent_name=s.FOUNDRY_AGENT_ID, definition=d,
                                          description="Judges explanations and fixes in CodeGuardian reports")
        print(f"Agent {v.name} version {v.version} is ready.")


if __name__ == "__main__":
    main()
