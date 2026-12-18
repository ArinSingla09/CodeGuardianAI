import os
import sys
import time

os.environ["ENV_FILE"] = ""  # tests never use the real keys in .env

import httpx
import pytest

sys.path.insert(0, ".")
from run_local import Stack  # noqa: E402

BUSY = ("queued", "running")


class Client(httpx.Client):
    def finish(self, scan_id: str, timeout: float = 180) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            run = self.get(f"/scans/{scan_id}").json()
            if run["status"] not in BUSY:
                return run
            time.sleep(0.3)
        raise AssertionError(f"{scan_id} did not finish: {run}")

    def scan(self, repo="demo/seeded-repo", **options) -> dict:
        r = self.post("/scans", json={"repo": repo, "options": options})
        assert r.status_code == 202, r.text
        return self.finish(r.json()["scan_id"])

    def open_pr(self, n: int) -> dict:
        return self.finish(self.post(f"/demo/prs/{n}/open").json()["scan_id"])

    def report(self, run: dict) -> dict:
        return self.get(f"/scans/{run['scan_id']}/report.json").json()


def start(tmp, offset, env=None):
    s = Stack(offset, {"DATA_DIR": str(tmp / "data"), "WORK_DIR": str(tmp / "work"), **(env or {})})
    s.logs = tmp / "logs"
    return s.start()


@pytest.fixture(scope="session")
def stack(tmp_path_factory):
    s = start(tmp_path_factory.mktemp("stack"), 5000)
    yield s
    s.stop()


@pytest.fixture(scope="session")
def api(stack):
    with Client(base_url=stack.url(), timeout=60) as c:
        yield c
