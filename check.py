"""Check the AI keys, or rehearse the whole demo.

    python check.py ai                 # do the keys in .env work?
    python check.py slack              # does SLACK_WEBHOOK_URL post to the channel?
    python check.py demo               # one scan and three pull requests against the running stack
    python check.py demo --all         # one scan and all ten pull requests
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import time

import httpx

from common.config import settings

HELP = {
    401: "The key does not belong to this endpoint. Copy both from the same resource.",
    403: "Access refused. Key access may be turned off, or a network rule blocks this computer.",
    404: "No deployment with this name. Copy the name from Foundry, Models + endpoints (not the model name).",
    429: "Rate limit. Wait a minute, raise the deployment's tokens per minute, or set LLM_CONCURRENCY=1.",
}
failed = 0


def say(ok: bool, name: str, detail: str = "") -> bool:
    global failed
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}{': ' + detail if detail else ''}", flush=True)
    return ok


def why(e: BaseException) -> str:
    while e.__cause__ and not getattr(e, "status_code", None):
        e = e.__cause__
    code = getattr(e, "status_code", None)
    if code is None and "onnect" in type(e).__name__ + str(e):
        return "Cannot reach the endpoint. Check AOAI_ENDPOINT for typing mistakes."
    return f"{HELP.get(code, '')} [{code or type(e).__name__}: {str(e)[:160]}]".strip()


async def check_ai() -> None:
    from agent_framework import Agent
    from agent_framework.openai import OpenAIChatClient
    from pydantic import BaseModel

    from common.config import azure_credential
    from common.llm import structured
    from rag.ingest import embed

    class Answer(BaseModel):
        vulnerable: bool
        reason: str

    s = settings()
    if not say(s.llm_enabled, "AOAI_ENDPOINT is set", s.AOAI_ENDPOINT or "add it to .env"):
        return
    print(f"      Sign-in: {'key from .env' if s.AOAI_API_KEY else 'your az login (does not work in Docker, set AOAI_API_KEY)'}")

    async def chat():
        a = await structured("Say whether the code is vulnerable.", 'db.execute("select * from t where id=" + user_id)',
                             Answer, "check")
        return f"answered, vulnerable={a.vulnerable}"

    async def vectors():
        return f"{len((await asyncio.to_thread(embed, ['hello']))[0])} dimensions"

    async def gate():
        auth = {"api_key": s.AOAI_API_KEY} if s.AOAI_API_KEY else {"credential": azure_credential()}
        client = OpenAIChatClient(model=s.CHAT_DEPLOYMENT, azure_endpoint=s.AOAI_ENDPOINT, **auth)
        return "answered" if (await Agent(client, name="check", instructions="Reply OK.").run("Hi")).text else "empty"

    for name, fn in ((f"Chat model, deployment '{s.CHAT_DEPLOYMENT}'", chat),
                     ("PR gate agent (Agent Framework)", gate),
                     (f"Embeddings, deployment '{s.EMBED_DEPLOYMENT}' (only needed with Azure AI Search)", vectors)):
        try:
            say(True, name, await fn())
        except Exception as e:  # noqa: BLE001
            say(False, name, why(e))


async def check_slack() -> None:
    from common import slack

    s = settings()
    if not say(bool(s.SLACK_WEBHOOK_URL), "SLACK_WEBHOOK_URL is set", "" if s.SLACK_WEBHOOK_URL else
               "create an Incoming Webhook (README, Slack) and add it to .env"):
        return
    is_hook = s.SLACK_WEBHOOK_URL.startswith(slack.HOOK_PREFIX)
    if not say(is_hook, "It is a Slack webhook", "" if is_hook else f"must start with {slack.HOOK_PREFIX}"):
        return
    ok = await slack.test_message()
    say(ok, "Test message posted", "look in the channel" if ok else
        "Slack refused it, or there is no internet access. A revoked or mistyped webhook needs a new one.")
    print(f"      Messages sent for: {s.SLACK_NOTIFY}")


def check_demo(url: str, key: str, every: bool) -> None:
    c = httpx.Client(base_url=url, timeout=60, headers={"X-API-Key": key} if key else {})

    def finish(scan_id: str) -> dict:
        end = time.time() + 1000
        while time.time() < end:
            run = c.get(f"/scans/{scan_id}").json()
            if run["status"] not in ("queued", "running"):
                return run
            time.sleep(1)
        return {**run, "errors": ["still running after 1000 seconds"]}

    for _ in range(30):  # just after "docker compose up" the console needs a few seconds
        try:
            c.get("/services")
            break
        except httpx.TransportError:
            time.sleep(1)
    try:
        sv = c.get("/services").raise_for_status().json()
    except httpx.HTTPError as e:
        say(False, "Console", f"{url} does not answer. Run: docker compose up -d --build [{e}]")
        return
    down = [s["name"] for s in sv["services"] if s["status"] != "up"]
    say(not down, "All services are up", ", ".join(down))
    print(f"      Reasoning: {sv['backends']['Reasoning']}")
    hidden = [f for f in c.get("/feedback", params={"repository": "demo/seeded-repo"}).json()
              if f["verdict"] in ("false_positive", "accepted_risk")]
    say(not hidden, "No findings are suppressed", f"{len(hidden)} suppressed, remove them on the Memory page" if hidden else "")

    run = finish(c.post("/scans", json={"repo": "demo/seeded-repo"}).raise_for_status().json()["scan_id"])
    n, calls = (run.get("counts") or {}).get("total", 0), (run.get("usage") or {}).get("llm_calls", 0)
    say(run["status"] == "completed" and n >= 25, "Repository scan",
        f"{run['status']}, {n} findings, {run.get('duration')} s, {calls} model calls {run['errors'] or ''}")
    if run.get("llm"):
        bad = [w for w in run.get("warnings") or []]
        say(calls > 0 and not bad, "The model took part in the scan", bad[0][:300] if bad else f"{calls} calls")
    pdf = c.get(f"/scans/{run['scan_id']}/report.pdf")
    say(pdf.content.startswith(b"%PDF"), "PDF report")

    for p in c.get("/demo/prs").json():
        if every or p["number"] in (1, 3, 6):
            r = finish(c.post(f"/demo/prs/{p['number']}/open").json()["scan_id"])
            say(r["decision"] == p["expected"] and r["status"] != "failed", f"PR {p['number']} {p['title']}",
                f"expected {p['expected']}, got {r['decision']}, {r.get('duration')} s {r['errors'] or ''}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=["ai", "slack", "demo"])
    ap.add_argument("--url", default="http://127.0.0.1:8088")
    ap.add_argument("--key", default="", help="API key, when the stack needs one")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()
    if a.what == "demo":
        check_demo(a.url, a.key, a.all)
    else:
        asyncio.run(check_ai() if a.what == "ai" else check_slack())
    print("\nReady." if not failed else f"\n{failed} check(s) failed.")
    sys.exit(bool(failed))
