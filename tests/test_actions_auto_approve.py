"""Tests for actions_auto_approve against a fake GitHub API."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

import pytest

import actions_auto_approve as aaa

REPO = "monperrus/crawler-user-agents"


class FakeGitHub:
    def __init__(self, globs: list[str] | None, runs: list[dict[str, Any]], pulls: list[dict[str, Any]],
                 files: dict[str, list[dict[str, Any]]], comments: list[dict[str, Any]] | None = None):
        self.globs, self.runs, self.pulls, self.files = globs, runs, pulls, files
        self.comments = comments or []
        self.calls: list[tuple[str, str]] = []

    def __call__(self, method: str, path: str, token: str | None = None, body: Any = None) -> tuple[int, Any]:
        self.calls.append((method, path))
        base = path.split("?")[0]
        page = int(dict(p.split("=") for p in path.split("?")[1].split("&")).get("page", 1)) if "?" in path else 1
        if base.endswith(aaa.CONFIG_PATH):
            if self.globs is None:
                return 404, None
            return 200, {"content": base64.b64encode(json.dumps({"paths": self.globs}).encode()).decode()}
        if base.endswith("/actions/runs"):
            return 200, {"workflow_runs": self.runs if page == 1 else []}
        if base.endswith("/pulls"):
            return 200, self.pulls if page == 1 else []
        if "/compare/" in base:
            return 200, {"files": self.files[base.split("...")[1]]}
        if base.endswith("/comments"):
            if method == "POST":
                self.comments.append(body)
                return 201, body
            return 200, self.comments if page == 1 else []
        if base.endswith("/approve"):
            return 201, None
        if base.endswith("/access_tokens"):
            return 201, {"token": "tok"}
        raise AssertionError(f"unexpected call {method} {path}")

    def approved(self) -> list[str]:
        return [p for m, p in self.calls if p.endswith("/approve")]


def run(rid: int, sha: str, fork: str = "alice/crawler-user-agents", event: str = "pull_request") -> dict[str, Any]:
    return {"id": rid, "event": event, "head_sha": sha, "head_repository": {"full_name": fork}, "pull_requests": []}


def pull(number: int, sha: str, fork: str = "alice/crawler-user-agents") -> dict[str, Any]:
    return {"number": number, "head": {"sha": sha, "repo": {"full_name": fork}}, "base": {"sha": "base0"}}


def files(*names: str) -> list[dict[str, Any]]:
    return [{"filename": n} for n in names]


def test_data_only_pr_is_approved_and_commented_once() -> None:
    gh = FakeGitHub(["crawler-user-agents.json"], [run(1, "a"), run(2, "a")], [pull(7, "a")],
                    {"a": files("crawler-user-agents.json")})
    result = aaa.sweep(REPO, "tok", gh)
    assert result["approved"] == [1, 2]
    assert len(gh.comments) == 1 and aaa.MARKER in gh.comments[0]["body"]
    # a second sweep (next webhook) does not comment again
    aaa.sweep(REPO, "tok", gh)
    assert len(gh.comments) == 1


def test_code_change_is_left_for_a_human() -> None:
    gh = FakeGitHub(["crawler-user-agents.json"], [run(1, "a")], [pull(7, "a")],
                    {"a": files("crawler-user-agents.json", "validate.py")})
    result = aaa.sweep(REPO, "tok", gh)
    assert result["approved"] == [] and gh.approved() == [] and gh.comments == []
    assert "validate.py" in result["skipped"][0]["reason"]


def test_rename_from_outside_allowlist_is_refused() -> None:
    gh = FakeGitHub(["*.json"], [run(1, "a")], [pull(7, "a")],
                    {"a": [{"filename": "x.json", "previous_filename": ".github/workflows/ci.yml"}]})
    assert aaa.sweep(REPO, "tok", gh)["approved"] == []


def test_repo_without_allowlist_is_untouched() -> None:
    gh = FakeGitHub(None, [run(1, "a")], [pull(7, "a")], {"a": files("crawler-user-agents.json")})
    assert aaa.sweep(REPO, "tok", gh) == {"repo": REPO, "configured": False}
    assert gh.approved() == []


def test_run_without_matching_pr_or_other_event_is_skipped() -> None:
    gh = FakeGitHub(["crawler-user-agents.json"],
                    [run(1, "stale"), run(2, "a", fork="mallory/x"), run(3, "a", event="push")],
                    [pull(7, "a")], {"a": files("crawler-user-agents.json")})
    result = aaa.sweep(REPO, "tok", gh)
    assert result["approved"] == [] and len(result["skipped"]) == 3


def test_too_many_files_is_refused() -> None:
    gh = FakeGitHub(["*"], [run(1, "a")], [pull(7, "a")], {"a": files(*[f"f{i}" for i in range(300)])})
    assert aaa.sweep(REPO, "tok", gh)["approved"] == []


def test_webhook_rejects_bad_signature() -> None:
    config = {"webhook_secret": "s", "id": 1, "pem": "x"}
    assert aaa.handle_webhook(config, "pull_request", "sha256=00", b"{}")[0] == 401
    assert aaa.handle_webhook(config, "pull_request", None, b"{}")[0] == 401


def test_webhook_with_good_signature_sweeps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aaa, "app_jwt", lambda app_id, pem: "jwt")
    gh = FakeGitHub(["crawler-user-agents.json"], [run(1, "a")], [pull(7, "a")],
                    {"a": files("crawler-user-agents.json")})
    body = json.dumps({"installation": {"id": 5}, "repository": {"full_name": REPO}}).encode()
    sig = "sha256=" + hmac.new(b"s", body, hashlib.sha256).hexdigest()
    status, result = aaa.handle_webhook({"webhook_secret": "s", "id": 1, "pem": "x"}, "workflow_run", sig, body, gh)
    assert status == 200 and result["approved"] == [1]
    assert ("POST", "/app/installations/5/access_tokens") in gh.calls


def test_convert_refuses_an_app_owned_by_someone_else() -> None:
    def api(method: str, path: str, token: str | None = None, body: Any = None) -> tuple[int, Any]:
        return 201, {"owner": {"login": "mallory"}, "id": 1, "slug": "s", "html_url": "h", "pem": "p",
                     "webhook_secret": "w"}

    with pytest.raises(PermissionError):
        aaa.convert("abc123", api)
    with pytest.raises(ValueError):
        aaa.convert("../../repos", api)


def test_app_jwt_is_signed_with_the_app_key() -> None:
    jwt = pytest.importorskip("jwt")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    token = aaa.app_jwt(42, pem, now=1_000_000)
    claims = jwt.decode(token, key.public_key(), algorithms=["RS256"], options={"verify_exp": False})
    assert claims["iss"] == "42" and claims["exp"] - claims["iat"] == 600


def test_handle_routes_requests_through_setup_and_status() -> None:
    store: dict[str, Any] = {}

    def api(method: str, path: str, token: str | None = None, body: Any = None) -> tuple[int, Any]:
        assert path == "/app-manifests/c0de/conversions"
        return 201, {"owner": {"login": aaa.OWNER}, "id": 1, "slug": "aaa", "html_url": "https://github.com/apps/aaa",
                     "pem": "p", "webhook_secret": "w"}

    def load() -> dict[str, Any] | None:
        return store.get("c")

    def save(c: dict[str, Any]) -> None:
        store["c"] = c

    def call(method: str, query: str = "", headers: dict[str, str] | None = None) -> aaa.Response:
        return aaa.handle(method, query, headers or {}, b"{}", load, save, api)

    assert call("GET")[2]["configured"] is False
    assert call("POST")[0] == 503
    assert "settings/apps/new" in call("GET", "setup")[2]
    assert call("GET", "code=c0de")[0] == 200 and store["c"]["webhook_secret"] == "w"
    assert call("GET")[2] == {"configured": True, "app": "aaa", "html_url": "https://github.com/apps/aaa"}
    assert call("GET", "setup")[0] == 409 and call("GET", "code=c0de")[0] == 409  # first writer wins
    assert call("POST", headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=0"})[0] == 401
    assert call("PUT")[0] == 405


def test_installation_sweeps_the_installed_repositories(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aaa, "app_jwt", lambda app_id, pem: "jwt")
    gh = FakeGitHub(["crawler-user-agents.json"], [run(1, "a")], [pull(7, "a")],
                    {"a": files("crawler-user-agents.json")})
    body = json.dumps({"action": "created", "installation": {"id": 5},
                       "repositories": [{"full_name": REPO}]}).encode()
    sig = "sha256=" + hmac.new(b"s", body, hashlib.sha256).hexdigest()
    status, result = aaa.handle_webhook({"webhook_secret": "s", "id": 1, "pem": "x"}, "installation", sig, body, gh)
    assert status == 200 and result["sweeps"][0]["approved"] == [1]


def test_comment_links_to_the_endpoint_and_browsers_get_a_page() -> None:
    gh = FakeGitHub(["crawler-user-agents.json"], [run(1, "a")], [pull(7, "a")],
                    {"a": files("crawler-user-agents.json")})
    aaa.sweep(REPO, "tok", gh)
    assert f"]({aaa.ENDPOINT})" in gh.comments[0]["body"]
    status, ctype, body = aaa.handle("GET", "", {"Accept": "text/html,*/*"}, b"", lambda: None, lambda c: None)
    assert (status, ctype) == (200, "text/html") and aaa.HOMEPAGE in body
    assert aaa.handle("GET", "", {}, b"", lambda: None, lambda c: None)[1] == "application/json"
