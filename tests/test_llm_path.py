"""The Azure OpenAI code path against a local stand-in. Proves wiring and guardrails, not model quality."""
import os
import subprocess
import sys
import time

import httpx
import pytest

from tests.conftest import Client, start

pytestmark = pytest.mark.integration


def llm_stack(tmp, offset, mode):
    port = 9300 + offset // 1000
    fake = subprocess.Popen([sys.executable, "-m", "uvicorn", "tests.fake_aoai:app", "--port", str(port),
                             "--log-level", "warning"], env={**os.environ, "MODE": mode})
    url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            httpx.get(url + "/calls")
            break
        except httpx.HTTPError:
            time.sleep(0.2)
    s = start(tmp, offset, {"AOAI_ENDPOINT": url, "AOAI_API_KEY": "not-a-real-key",
                            "CHAT_DEPLOYMENT": "gpt-4o"})
    return s, fake, url


@pytest.fixture(scope="module")
def honest(tmp_path_factory):
    s, fake, url = llm_stack(tmp_path_factory.mktemp("honest"), 6000, "honest")
    with Client(base_url=s.url(), timeout=60) as c:
        yield c, url
    s.stop()
    fake.kill()


@pytest.fixture(scope="module")
def hostile(tmp_path_factory):
    s, fake, _ = llm_stack(tmp_path_factory.mktemp("hostile"), 7000, "hostile")
    with Client(base_url=s.url(), timeout=60) as c:
        yield c
    s.stop()
    fake.kill()


def test_model_adds_findings_and_inventions_are_dropped(honest):
    api, url = honest
    run = api.scan()
    assert run["status"] == "completed" and not run["warnings"], run["warnings"]
    assert run["usage"]["llm_calls"] > 10 and run["usage"]["input_tokens"] > 1000
    rep = api.report(run)
    idor = next(f for f in rep["findings"] if f["cwe"] == "CWE-639")
    assert idor["start_line"] == 23 and idor["sources"] == ["llm"]  # wrong line from the model was corrected
    assert not any(f["title"] == "Invented" for f in rep["findings"])
    assert any(c["name"] == "judgement" and "Azure OpenAI" in c["result"] for c in rep["validation"]["checks"])
    calls = httpx.get(url + "/calls").json()
    assert "DraftList:read_file:ok" in calls
    assert {"DraftList:doubled", "Verdict:doubled"} <= set(calls)  # malformed answers were asked again, not failed


def test_gate_summary_written_by_maf_agent(honest):
    api, _ = honest
    run = api.open_pr(1)
    assert run["decision"] == "block"
    summary = run["gate"]["summary"]
    assert "This change needs work." in summary and "@everyone" not in summary


def test_hostile_model_cannot_open_the_gate(hostile):
    """Every verdict says 'not real'. PRs with analyser evidence must still be blocked."""
    for n in (1, 4, 6, 10):
        assert hostile.open_pr(n)["decision"] == "block", n
