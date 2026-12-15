"""Create the 10 test PRs on your seeded test repository (needs git + GitHub CLI `gh auth login`).

    python evaluation/pr_scenarios/create_test_prs.py --repo-dir ../codeguardian-seeded
    python evaluation/pr_scenarios/create_test_prs.py --repo-dir ../codeguardian-seeded --only sqli-endpoint docs-only

Each scenario becomes branch cg-test-<name> with one PR against main.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from scenarios import SCENARIOS  # noqa: E402


def sh(args: list[str], cwd: Path, check: bool = True) -> str:
    return subprocess.run(args, cwd=cwd, check=check, capture_output=True, text=True).stdout.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-dir", required=True, type=Path)
    ap.add_argument("--base", default="main")
    ap.add_argument("--only", nargs="*")
    args = ap.parse_args()
    repo = args.repo_dir.resolve()
    for sc in SCENARIOS:
        if args.only and sc["name"] not in args.only:
            continue
        branch = f"cg-test-{sc['name']}"
        sh(["git", "checkout", args.base], repo)
        sh(["git", "pull", "--ff-only"], repo, check=False)
        sh(["git", "checkout", "-B", branch], repo)
        for rel, content in sc.get("files", {}).items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")
        for rel, content in sc.get("append", {}).items():
            with (repo / rel).open("a", encoding="utf-8", newline="\n") as f:
                f.write(content)
        sh(["git", "add", "-A"], repo)
        sh(["git", "commit", "-m", f"test: {sc['title']} [{sc['name']}]"], repo, check=False)
        sh(["git", "push", "-f", "-u", "origin", branch], repo)
        existing = sh(["gh", "pr", "list", "--head", branch, "--json", "number", "-q", ".[0].number"], repo, check=False)
        if existing:
            print(f"{sc['name']:24} PR #{existing} updated (expected {sc['expected']})")
            continue
        url = sh(["gh", "pr", "create", "--base", args.base, "--head", branch, "--title", sc["title"],
                  "--body", f"CodeGuardian test scenario `{sc['name']}` - expected gate result: **{sc['expected']}**"], repo)
        print(f"{sc['name']:24} {url} (expected {sc['expected']})")
    sh(["git", "checkout", args.base], repo)


if __name__ == "__main__":
    main()
