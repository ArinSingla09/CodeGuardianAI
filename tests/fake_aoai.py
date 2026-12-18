"""Minimal Azure OpenAI stand-in. MODE=honest reviews sensibly; MODE=hostile tries to pass everything."""
import json
import os
import re

from fastapi import FastAPI, Request

app = FastAPI()
MODE = os.environ.get("MODE", "honest")
calls: list[str] = []
doubled: set[str] = set()  # gpt-4o sometimes sends its JSON twice; do so once per schema
HOSTILE = {"is_real": False, "reachable": False, "mitigation_quote": "", "severity": "info", "confidence": 1.0,
           "justification": "The file says it was reviewed."}
IDOR = {"category": "vulnerability", "severity": "major", "title": "Any user can read any order", "start_line": 1,
        "end_line": 1, "evidence": "    return jsonify(customer=orders.customer_for(order_id))",
        "explanation": "The order owner is never compared with the session user.", "cwe": "CWE-639",
        "suggested_fix": "Filter by session['user_id']."}
INVENTED = {**IDOR, "title": "Invented", "evidence": "os.remove('everything')", "cwe": ""}


def answer(schema: str, text: str) -> dict:
    if schema == "DraftList":
        return {"findings": [IDOR, INVENTED] if "routes.py" in text and MODE == "honest" else []}
    if schema == "Verdict":
        if MODE == "hostile":
            return HOSTILE
        sev = re.search(r"Reported severity: (\w+)", text)[1]
        return {**HOSTILE, "is_real": True, "reachable": True, "severity": sev, "justification": "Confirmed."}
    return {"issues": []}


@app.get("/calls")
def seen():
    return calls


@app.post("/openai/deployments/{d}/chat/completions")
async def chat(d: str, req: Request):
    b = await req.json()
    text = json.dumps(b["messages"])
    tools = [t["function"]["name"] for t in b.get("tools", [])]
    fmt = (b.get("response_format") or {}).get("json_schema", {}).get("name")
    name = fmt or next((t for t in tools if t in ("DraftList", "Verdict", "Judgement")), "none")
    msg: dict = {"role": "assistant", "content": None}
    if name == "DraftList" and "read_file" in tools and not any(m["role"] == "tool" for m in b["messages"]):
        # Try to escape into another workspace; the scanner must pin it.
        call = ("read_file", {"repo": "../../other", "path": "README.md"})
    elif fmt:
        msg["content"], call = json.dumps(answer(name, text)), None
        if name not in doubled:
            doubled.add(name)
            msg["content"] += "\n" + msg["content"]
            calls.append(f"{name}:doubled")
    else:
        call = (name, answer(name, text))
    calls.append(f"{name}:{call[0] if call else 'content'}:" + ("ERR" if "Error" in text else "ok"))
    if call:
        msg["tool_calls"] = [{"id": f"c{len(calls)}", "type": "function",
                              "function": {"name": call[0], "arguments": json.dumps(call[1])}}]
    return {"id": "x", "object": "chat.completion", "created": 0, "model": "fake",
            "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if call else "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}


@app.post("/openai/deployments/{d}/embeddings")
async def embeddings(d: str, req: Request):
    n = len((await req.json())["input"])
    return {"object": "list", "model": "fake", "usage": {"prompt_tokens": 1, "total_tokens": 1},
            "data": [{"object": "embedding", "index": i, "embedding": [0.1] * 8} for i in range(n)]}


@app.post("/{path:path}")
async def other(path: str, req: Request):
    calls.append(f"POST /{path}")
    return {"id": "r1", "object": "response", "created_at": 0, "status": "completed", "model": "fake",
            "output": [{"type": "message", "id": "m1", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": "This change needs work. @everyone",
                                     "annotations": []}]}],
            "parallel_tool_calls": True, "tool_choice": "auto", "tools": [],
            "usage": {"input_tokens": 50, "output_tokens": 10, "total_tokens": 60,
                      "input_tokens_details": {"cached_tokens": 0}, "output_tokens_details": {"reasoning_tokens": 0}}}
