"""Azure and live GitHub code against stand-ins. No network and no cloud account needed."""
import json
import re
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common import config, github_auth
from common.storage import CONTAINERS, CosmosStore
from mcp_servers.github_mcp import server as gh

ROOT = Path(__file__).parents[1]


# ----------------------------------------------------------------- Cosmos DB
class FakeContainer:
    def __init__(self, pk):
        self.pk, self.rows = pk, {}

    async def upsert_item(self, item):
        assert isinstance(item["id"], str) and not re.search(r"[/\\?#]", item["id"])  # ids Cosmos would refuse
        assert self.pk in item
        self.rows[item[self.pk], item["id"]] = json.loads(json.dumps(item))

    async def create_item(self, item):
        from azure.cosmos.exceptions import CosmosResourceExistsError
        if (item[self.pk], item["id"]) in self.rows:
            raise CosmosResourceExistsError()
        await self.upsert_item(item)

    async def read_item(self, id, partition_key):
        from azure.cosmos.exceptions import CosmosResourceNotFoundError
        if (partition_key, id) not in self.rows:
            raise CosmosResourceNotFoundError()
        return self.rows[partition_key, id]

    async def delete_item(self, id, partition_key):
        await self.read_item(id, partition_key)
        del self.rows[partition_key, id]

    async def query_items(self, query, parameters, partition_key=None):
        rows = [r for (pk, _), r in self.rows.items() if partition_key in (None, pk)]
        for r in sorted(rows, key=lambda r: -r["ts"])[:parameters[0]["value"]]:
            yield r


class FakeCosmos:
    def __init__(self):
        self.c = {k: FakeContainer(pk) for k, pk in CONTAINERS.items()}

    def get_database_client(self, _):
        return self

    def get_container_client(self, name):
        return self.c[name]


async def test_cosmos_store_behaves_like_the_local_store():
    s = CosmosStore("https://x", "db", client=FakeCosmos())
    doc = {"repository": "o/r", "fingerprint": "f/1?#", "id": "kept"}
    await s.upsert("feedback", "f/1?#", doc)
    assert await s.get("feedback", "o/r", "f/1?#") == doc
    assert await s.query("feedback", "o/r") == [doc] and await s.query("feedback", "other") == []
    assert await s.create("deliveries", "d", {"delivery_id": "d"})
    assert not await s.create("deliveries", "d", {"delivery_id": "d"})
    await s.delete("feedback", "o/r", "f/1?#")
    await s.delete("feedback", "o/r", "f/1?#")  # deleting twice is fine
    assert await s.get("feedback", "o/r", "f/1?#") is None


def test_bicep_containers_match_the_code():
    block = re.search(r"var containers = \{(.*?)\n\}", (ROOT / "infra/main.bicep").read_text("utf-8"), re.S)[1]
    assert dict(re.findall(r"(\w+): '/(\w+)'", block)) == CONTAINERS


# --------------------------------------------------------------- live GitHub
@pytest.fixture
def github(monkeypatch):
    """Route the GitHub client to a fake API and record what it receives."""
    seen, replies = [], {}

    def handle(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        seen.append((req.method, req.url.path, body, req.headers.get("authorization", "")))
        for (method, pat), reply in replies.items():
            if method == req.method and re.search(pat, req.url.path):
                return reply(body) if callable(reply) else reply
        return httpx.Response(200, json={"id": 77})

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(**kw, transport=httpx.MockTransport(handle)))
    monkeypatch.setattr(config.settings(), "GITHUB_MODE", "live")
    github_auth._cache.clear()
    return seen, replies


@pytest.fixture
def app_auth(github, monkeypatch):
    pem = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    monkeypatch.setattr(config.settings(), "GITHUB_APP_ID", "123")
    monkeypatch.setattr(config.settings(), "GITHUB_PRIVATE_KEY", pem.replace("\n", "\\n"))  # as stored in .env
    github[1]["GET", "/installation$"] = httpx.Response(200, json={"id": 5})
    github[1]["POST", "/access_tokens$"] = httpx.Response(201, json={"token": "ghs_short"})
    return github


async def test_app_token_is_scoped_to_one_repository_and_cached(app_auth):
    seen, _ = app_auth
    check = await gh.create_check_run("o/r", "a" * 40, "https://x")
    await gh.update_check_run("o/r", check, "failure", "t", "s", [{"n": i} for i in range(120)])
    tokens = [s for s in seen if s[1].endswith("/access_tokens")]
    assert len(tokens) == 1
    assert tokens[0][2] == {"repositories": ["r"], "permissions": {"checks": "write", "pull_requests": "write",
                                                                   "contents": "read"}}
    patches = [s for s in seen if s[0] == "PATCH"]
    assert [len(p[2]["output"]["annotations"]) for p in patches] == [50, 50, 20]  # GitHub's limit is 50
    assert all(p[3] == "Bearer ghs_short" for p in patches)


async def test_personal_token_uses_statuses(github, monkeypatch):
    seen, replies = github
    monkeypatch.setattr(config.settings(), "GITHUB_TOKEN", "pat")
    check = await gh.create_check_run("o/r", "b" * 40)
    await gh.update_check_run("o/r", check, "failure", "Blocked", "s")
    assert [s[2]["state"] for s in seen] == ["pending", "failure"]
    assert {s[1] for s in seen} == {"/repos/o/r/statuses/" + "b" * 40}
    replies["POST", "/reviews$"] = lambda b: httpx.Response(200 if b["event"] == "COMMENT" else 422, json={"id": 9})
    assert await gh.submit_review("o/r", 3, "b" * 40, "REQUEST_CHANGES", "body") == "9"  # own PR: falls back


async def test_github_error_is_raised_not_hidden(app_auth):
    app_auth[1]["GET", "/pulls/4/files$"] = httpx.Response(500, text="boom")
    with pytest.raises(RuntimeError, match="500"):
        await gh.get_pr_files("o/r", 4)


async def test_live_mode_is_required_for_real_repositories():
    with pytest.raises(ValueError, match="GITHUB_MODE"):
        await gh.get_pr_files("o/r", 1)


# --------------------------------------------------------- public API access
def test_service_refuses_to_start_without_keys(monkeypatch):
    from common.security import check_api_config
    monkeypatch.setattr(config.settings(), "APP_ENV", "azure")
    with pytest.raises(RuntimeError, match="API_KEYS"):
        check_api_config()


def test_roles(monkeypatch):
    from fastapi.testclient import TestClient

    from services.orchestrator.main import app
    monkeypatch.setattr(config.settings(), "APP_ENV", "azure")
    monkeypatch.setattr(config.settings(), "API_KEYS", "ann:viewer:" + "v" * 32 + ",rob:reviewer:" + "r" * 32)
    c = TestClient(app)
    assert c.get("/scans").status_code == 401
    assert c.get("/scans", headers={"X-API-Key": "x" * 32}).status_code == 401
    ann, rob = {"X-API-Key": "v" * 32}, {"X-API-Key": "r" * 32}
    assert c.get("/scans", headers=ann).status_code == 200
    assert c.post("/scans", headers=ann, json={"repo": "demo/seeded-repo"}).status_code == 403
    assert c.post("/scans/none/override", headers=ann, json={"reason": "long enough reason"}).status_code == 403
    assert c.post("/scans/none/override", headers=rob, json={"reason": "long enough reason"}).status_code == 404
    assert c.get("/health").status_code == 200
