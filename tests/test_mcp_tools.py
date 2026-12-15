import pytest

from common.evidence import evidence_matches, mask_secret_literals
from mcp_servers.analysis_mcp import normalisers as norm
from mcp_servers.analysis_mcp.server import run_bandit, run_linter
from mcp_servers.repo_mcp import server as repo


def test_path_traversal_rejected(cloned_seeded):
    for bad in ("../../etc/passwd", "..\\..\\windows\\win.ini", "/etc/passwd"):
        with pytest.raises(ValueError):
            repo.read_file(cloned_seeded, bad)
    with pytest.raises(ValueError):
        repo.list_files("../outside")


def test_read_file_line_range(cloned_seeded):
    out = repo.read_file(cloned_seeded, "app/db/users.py", 11, 12)
    assert out["content"].startswith("11: ") and "% name" in out["content"] and out["total_lines"] > 40


def test_file_info_and_search(cloned_seeded):
    assert repo.get_file_info(cloned_seeded, "app/config.py")["exists"]
    assert not repo.get_file_info(cloned_seeded, "nope/missing.py")["exists"]
    hits = repo.search_code(cloned_seeded, "pickle.loads")["results"]
    assert hits and hits[0]["path"] == "app/services/session.py"


def test_deny_list():
    assert repo.is_denied("certs/server.pem") and repo.is_denied(".env.production")
    assert not repo.is_denied("app/main.py")


def test_run_bandit_returns_valid_findings(cloned_seeded):
    out = run_bandit(cloned_seeded)
    assert out["available"]
    rules = {f["rule_id"] for f in out["findings"]}
    assert {"bandit:B608", "bandit:B605", "bandit:B602", "bandit:B301", "bandit:B324", "bandit:B105"} <= rules
    assert "bandit:B404" not in rules  # noisy import check filtered
    secrets = [f for f in out["findings"] if f["cwe"] == "CWE-798"]
    assert secrets and all("****" in s["evidence"] and "Winter2024" not in s["evidence"] for s in secrets)
    # bandit's own message repeats the secret - it must be masked too
    assert all("Winter2024" not in s["explanation"] and "9f8e7d6c" not in s["explanation"] for s in secrets)


def test_run_linter_detects_bugs_and_smells(cloned_seeded):
    rules = {f["rule_id"] for f in run_linter(cloned_seeded)["findings"]}
    assert {"ruff:SIM115", "ruff:B006", "ruff:F632", "ruff:C901", "ruff:E722", "ruff:F401"} <= rules


def test_bandit_normaliser_reads_evidence_from_file(cloned_seeded, isolated):
    data = {"results": [{"filename": "app/db/users.py", "line_number": 21, "line_range": [21], "test_id": "B608",
                         "issue_severity": "MEDIUM", "issue_confidence": "LOW", "issue_text": "SQL",
                         "code": "TOOL OUTPUT IS NOT TRUSTED", "issue_cwe": {"id": 89}}]}
    out = norm.normalise_bandit(data, isolated / "work" / cloned_seeded)
    assert out[0]["evidence"].startswith("cur.execute(f\"SELECT") and out[0]["severity"] == "critical"
    assert out[0]["owasp"] == "A03:2021 Injection"


def test_evidence_matching_and_masking():
    code = 'DB_PASSWORD = "Winter2024!Prod#77"\nx = 1'
    masked = mask_secret_literals('DB_PASSWORD = "Winter2024!Prod#77"')
    assert masked == 'DB_PASSWORD = "Wint****"'
    assert evidence_matches(masked, code)
    assert evidence_matches("x   =   1", code)
    assert not evidence_matches("y = 2", code)
    assert not evidence_matches("", code)
