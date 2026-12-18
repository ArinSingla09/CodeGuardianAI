"""Schema, policy, masking, path safety, validation rules, checkpointing."""
import ast
from pathlib import Path
from typing import TypedDict

import pytest
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt
from pydantic import ValidationError

from common.checkpointer import StoreCheckpointer
from common.evidence import evidence_matches
from common.masking import mask_for, mask_secrets
from common.models import Category, Decision, Finding, Severity, fingerprint
from common.policy import decide
from common.storage import SqliteStore
from mcp_servers.analysis_mcp import ast_checks
from mcp_servers.repo_mcp import server as repo_mcp
from rag.retrieve import retrieve
from services.report_agent.agent import build
from services.report_validator_agent.agent import check_report
from services.scanner_agent.agent import Draft, to_finding
from services.scanner_agent.merge import merge
from services.validator_agent.agent import Verdict, apply_verdict, is_test_dummy, rule_check


def finding(**kw) -> Finding:
    base = dict(id="F1", category="vulnerability", severity="critical", title="SQL injection", file_path="a.py",
                start_line=1, end_line=1, evidence="x = 1", explanation="why", suggested_fix="fix", cwe="CWE-89",
                family="sql-injection", sources=["semgrep"], confidence=0.9)
    return Finding(**(base | kw))


# -------------------------------------------------------------------- schema
def test_finding_round_trip():
    f = finding()
    assert Finding.model_validate_json(f.model_dump_json()) == f


@pytest.mark.parametrize("bad", [{"cwe": "89"}, {"severity": "high"}, {"start_line": 0}, {"confidence": 1.5}])
def test_finding_rejects_bad_values(bad):
    with pytest.raises(ValidationError):
        finding(**bad)


def test_fingerprint_survives_line_shift_and_whitespace():
    assert fingerprint(finding()) == fingerprint(finding(start_line=90, end_line=90, evidence="  x =  1"))
    assert fingerprint(finding()) != fingerprint(finding(evidence="x = 2"))


# -------------------------------------------------------------------- policy
@pytest.mark.parametrize("cat,sev,expected", [
    ("vulnerability", "critical", "block"), ("vulnerability", "major", "block"), ("bug", "major", "block"),
    ("error", "critical", "block"), ("vulnerability", "minor", "approve_with_warnings"),
    ("bug", "minor", "approve_with_warnings"), ("code_smell", "info", "approve_with_warnings"),
    ("code_smell", "major", "approve_with_warnings")])
def test_gate_policy(cat, sev, expected):
    g = decide([finding(category=cat, severity=sev)], scan_ok=True, report_ok=True)
    assert g.decision.value == expected


def test_gate_clean_and_fail_closed():
    assert decide([], scan_ok=True, report_ok=True).decision == Decision.APPROVE
    assert decide([], scan_ok=False, report_ok=True).decision == Decision.BLOCK
    assert decide([], scan_ok=True, report_ok=False).decision == Decision.BLOCK


def test_neighbour_findings_do_not_gate():
    assert decide([finding(gating=False)], scan_ok=True, report_ok=True).decision == Decision.APPROVE_WITH_WARNINGS


# ------------------------------------------------------------------- masking
def test_secrets_are_masked_and_still_verifiable():
    line = 'DB_PASSWORD = "Wint3r-Harbour-92"'
    masked = mask_for("CWE-798", line)
    assert "Harbour" not in masked
    f = finding(cwe="CWE-798", evidence=masked)
    assert evidence_matches(f, [line])
    assert not evidence_matches(f, ['OTHER = "Wint3r-Harbour-92"'])


def test_known_token_formats_are_masked():
    tok = "ghp_" + "a1B2" * 9
    assert tok not in mask_secrets(f"url = https://x:{tok}@github.com")


# --------------------------------------------------------------- path safety
@pytest.mark.parametrize("path", ["../secret", "../../etc/passwd", "a/../../x", "/etc/passwd", "C:/Windows/win.ini"])
def test_path_traversal_rejected(path, tmp_path, monkeypatch):
    monkeypatch.setattr(repo_mcp, "ROOT", tmp_path.resolve())
    (tmp_path / "ws").mkdir()
    with pytest.raises(ValueError):
        repo_mcp.inside("ws", path)


@pytest.mark.parametrize("ws", ["..", ".", "a/b", "../ws", ""])
def test_workspace_name_rejected(ws):
    with pytest.raises(ValueError):
        repo_mcp.workspace(ws)


@pytest.mark.parametrize("url", ["file:///etc", "ext::sh -c id", "http://github.com/a/b", "https://evil.test/a/b",
                                 "https://user:pw@github.com/a/b", "https://169.254.169.254/a/b", "git@github.com:a/b"])
async def test_clone_rejects_unsafe_urls(url):
    with pytest.raises(ValueError):
        await repo_mcp.clone_repo(url)


@pytest.mark.parametrize("ref", ["--upload-pack=x", "-x", "a..b", "a b"])
async def test_clone_rejects_unsafe_refs(ref):
    with pytest.raises(ValueError):
        await repo_mcp.clone_repo("owner/name", ref)


async def test_concurrent_demo_clones_survive_the_sweep(tmp_path, monkeypatch):
    """copytree keeps the source's old mtime; the next clone's sweep must not delete a running scan's copy."""
    monkeypatch.setattr(repo_mcp, "ROOT", tmp_path.resolve())
    first = (await repo_mcp.clone_repo("demo/seeded-repo"))["workspace"]
    await repo_mcp.clone_repo("demo/seeded-repo")  # runs _sweep()
    assert repo_mcp.workspace(first).is_dir()


# ---------------------------------------------------------- validation rules
def sqli(code: str, line: int) -> tuple[bool, str]:
    return rule_check(finding(start_line=line, end_line=line, evidence=code.splitlines()[line - 1]), code)


def test_constant_table_is_rejected():
    keep, why = sqli('T = "orders"\ndef f(c, n):\n    c.execute(f"select * from {T} limit ?", (n,))\n', 3)
    assert not keep and "constant" in why


def test_parameter_shadowing_a_constant_is_kept():
    assert sqli('T = "orders"\ndef f(c, T):\n    c.execute(f"select * from {T}")\n', 3)[0]


def test_query_built_in_steps_is_kept():
    """Regression: the hold-out set showed that += parts were ignored."""
    code = 'F = "id"\ndef f(c, term):\n    sql = "select " + F + " from d where t = "\n    sql += term\n    c.execute(sql)\n'
    assert sqli(code, 3)[0] and sqli(code, 5)[0]


def test_allow_list_guard():
    code = 'OK = ("a", "b")\ndef f(c, col):\n    if col not in OK:\n        raise ValueError\n    c.execute(f"select {col}")\n'
    assert not sqli(code, 5)[0]
    assert sqli(code.replace("    c.execute", "    col = other(col)\n    c.execute"), 6)[0]
    assert sqli(code.replace('OK = ("a", "b")\ndef f(c, col)', 'X = 1\ndef f(c, col, OK)'), 5)[0]


def test_placeholder_secret_rejected():
    for value, keep in (("<set-in-environment>", False), ("changeme-please", False), ("Tulip-Canyon-4471", True)):
        line = f'PASSWORD = "{value}"'
        assert rule_check(finding(family="hardcoded-secret", cwe="CWE-798", evidence=line), line)[0] is keep


@pytest.mark.parametrize("path,line,dummy", [
    ("tests/test_a.py", 'S(secret_key="secret-key")', True), ("tests/test_a.py", 'S(secret_key="a8F3kd92ls")', False),
    ("src/a.py", 'S(secret_key="secret-key")', False), ("src/latest.py", 'K = "secret-key"', False)])
def test_dummy_secret_only_in_tests(path, line, dummy):
    assert is_test_dummy(finding(family="hardcoded-secret", cwe="CWE-798", file_path=path, evidence=line), line) is dummy


def test_gitleaks_hit_is_never_a_dummy():
    line = 'K = "secret-key"'
    assert not is_test_dummy(finding(family="hardcoded-secret", cwe="CWE-798", file_path="tests/test_a.py",
                                     evidence=line, sources=["semgrep", "gitleaks"]), line)


# --------------------------------------------- limits on the model's opinion
def verdict(**kw) -> Verdict:
    return Verdict(**(dict(is_real=False, reachable=False, mitigation_quote="", severity="info", confidence=1,
                           justification="looks fine") | kw))


def test_model_cannot_dismiss_tool_evidence_without_a_quote():
    f = finding()
    keep, _ = apply_verdict(f, verdict(), "x = 1", False)
    assert keep and f.severity == Severity.CRITICAL


def test_model_can_dismiss_with_a_real_quote_only():
    text = "if host not in ALLOWED: raise ValueError\nx = 1"
    assert not apply_verdict(finding(), verdict(mitigation_quote="if host not in ALLOWED: raise ValueError"), text, False)[0]
    assert apply_verdict(finding(), verdict(mitigation_quote="host = sanitise(host)"), text, False)[0]
    assert apply_verdict(finding(), verdict(mitigation_quote="if host not in ALLOWED: raise ValueError"), text, True)[0]


def test_model_cannot_downgrade_below_blocking():
    f = finding()
    apply_verdict(f, verdict(is_real=True, severity="minor"), "x = 1", False)
    assert f.severity == Severity.CRITICAL


def test_llm_claim_without_real_evidence_is_dropped():
    d = Draft(category="bug", severity="major", title="t", start_line=1, end_line=1, evidence="not in file",
              explanation="e", cwe="", suggested_fix="f")
    assert to_finding(d, "a.py", ["x = 1"]) is None
    d.evidence = "y = 2"
    assert to_finding(d, "a.py", ["x = 1", "", "    y = 2"]).start_line == 3  # line corrected from evidence


# ---------------------------------------------------------------- AST checks
def families(code: str) -> set[str]:
    ast.parse(code)
    return {h[0] for h in ast_checks.check_file(code)[0]}


@pytest.mark.parametrize("code,expected", [
    ("def f(c):\n    r = c.fetchone()\n    return r[0]\n", {"none-dereference"}),
    ("def f(c):\n    r = c.fetchone()\n    if r is None:\n        return 0\n    return r[0]\n", set()),
    ("def f(c):\n    r = c.fetchone()\n    return r[0] if r else 0\n", set()),
    ("def f(c):\n    r = c.fetchone()\n    return r and r[0]\n", set()),
    ("def f(x):\n    return [x[i + 1] for i in range(3)] or x[len(x)]\n", {"off-by-one"}),
    ("def f(x):\n    for i in range(len(x) - 1):\n        print(x[i], x[i + 1])\n", set()),
    ("def f(p):\n    h = open(p)\n    return h.read()\n", {"resource-leak"}),
    ("def f(p):\n    h = open(p)\n    try:\n        return h.read()\n    finally:\n        h.close()\n", set()),
    ("def f(p):\n    h = open(p)\n    return h\n", set()),
    ("def f(x):\n    return sum(x) / len(x)\n", {"division-by-zero"}),
    ("def f(x):\n    return sum(x) / len(x) if x else 0\n", set()),
])
def test_ast_checks(code, expected):
    assert families(code) == expected


def test_merge_joins_tools_but_not_locations():
    a, b = finding(), finding(sources=["bandit"], confidence=0.6, start_line=2, end_line=2)
    far = finding(start_line=40, end_line=40)
    out = merge([a, b, far])
    assert len(out) == 2 and out[0].sources == ["semgrep", "bandit"] and out[0].confidence == 0.95


# -------------------------------------------------------- report and its check
def report(**kw) -> dict:
    return build({"meta": {"scan_id": "s", "tools": {}}, "inventory": {"scanned": ["a.py"], "skipped": []},
                  "findings": [finding(id="CG-0001").model_dump(mode="json")], **kw})


FILES = {"a.py": ["x = 1", "y = 2"]}


def test_good_report_passes():
    assert check_report(report(), FILES) == []


@pytest.mark.parametrize("change,check", [
    (lambda r: r["findings"][0].update(file_path="nope.py"), "path_exists"),
    (lambda r: r["findings"][0].update(end_line=99), "line_range"),
    (lambda r: r["findings"][0].update(evidence="invented()"), "evidence_match"),
    (lambda r: r["findings"][0].update(suggested_fix=" "), "required_fields"),
    (lambda r: r["findings"][0].update(cwe="SQLi"), "reference_format"),
    (lambda r: r["summary"]["by_severity"].update(critical=7), "summary_counts"),
    (lambda r: r["findings"].append(dict(r["findings"][0])), "duplicates"),
])
def test_corrupted_report_is_caught(change, check):
    r = report()
    change(r)
    assert check in {d["check"] for d in check_report(r, {**FILES, "nope.py": None})}


def test_rebuild_withholds_unverifiable_finding():
    r = report(defects=[{"check": "path_exists", "finding_id": "CG-0001", "detail": "missing"}], attempt=2)
    assert r["summary"]["total"] == 0 and r["withheld"][0]["id"] == "CG-0001"


# ---------------------------------------------------------------- retrieval
async def test_rag_returns_cited_source():
    rows = await retrieve("How should SQL queries be built safely in Python?", "python", 3)
    assert rows[0]["cwe_id"] == "CWE-89" and rows[0]["url"].startswith("https://")


# ------------------------------------------------------------- checkpointing
async def test_paused_run_resumes_after_restart(tmp_path):
    class S(TypedDict, total=False):
        log: list

    def graph():  # a new store and graph, as after a process restart
        g = StateGraph(S)
        g.add_node("a", lambda s: {"log": ["a"]})
        g.add_node("b", lambda s: {"log": s["log"] + [interrupt("need a human")]})
        g.add_edge(START, "a")
        g.add_edge("a", "b")
        g.add_edge("b", END)
        return g.compile(checkpointer=StoreCheckpointer(SqliteStore(tmp_path / "x.db")))

    cfg = {"configurable": {"thread_id": "t1"}}
    assert "__interrupt__" in await graph().ainvoke({}, cfg)
    assert (await graph().ainvoke(Command(resume="approved"), cfg))["log"] == ["a", "approved"]
    assert [c async for c in graph().checkpointer.alist(cfg)]


async def test_store_create_is_atomic(tmp_path):
    s = SqliteStore(tmp_path / "x.db")
    doc = {"delivery_id": "d1"}
    assert await s.create("deliveries", "d1", doc) and not await s.create("deliveries", "d1", doc)


@pytest.mark.parametrize("pasted", ["https://x.openai.azure.com", "https://x.openai.azure.com/openai/v1/",
                                    "https://x.openai.azure.com/openai/deployments/chat/chat/completions?api-version=1"])
def test_any_pasted_endpoint_form_works(pasted):
    from common.config import Settings
    assert Settings(AOAI_ENDPOINT=pasted).AOAI_ENDPOINT == "https://x.openai.azure.com/"


def test_env_example_has_no_comment_after_a_value():
    """docker compose would read the comment as the value."""
    rows = [r for r in Path(".env.example").read_text("utf-8").splitlines() if not r.startswith("#")]
    assert not [r for r in rows if "#" in r]


def test_category_values():
    assert {c.value for c in Category} == {"vulnerability", "bug", "code_smell", "error"}
