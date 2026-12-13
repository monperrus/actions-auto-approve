#!/usr/bin/python3
"""GitHub App webhook that approves fork pull request workflow runs touching only allowlisted files.

Deployed as one CGI script at https://api.monperrus.com/actions-auto-approve (see README.md).

- ``GET``            JSON status: whether the app is configured.
- ``GET ?setup``     starts GitHub's App manifest flow (only while nothing is configured).
- ``GET ?code=...``  manifest flow callback: stores the app's credentials in the keyring.
- ``POST``           webhook deliveries (HMAC-SHA256 verified).

The allowlist is ``.github/actions-auto-approve.json`` on the repository's default branch,
``{"paths": ["glob", ...]}``. Without it, nothing is approved in that repository.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import html
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

API = "https://api.github.com"
ENDPOINT = "https://api.monperrus.com/actions-auto-approve"
HOMEPAGE = "https://github.com/monperrus/actions-auto-approve"
OWNER = "monperrus"  # only an app owned by this account can be configured
CONFIG_PATH = ".github/actions-auto-approve.json"
KEYRING_SERVICE = "login2"
KEYRING_NAME = "actions-auto-approve"
MARKER = "<!-- actions-auto-approve -->"
MAX_FILES = 300  # the compare API lists at most 300 files; larger PRs are left for a human

Api = Callable[..., tuple[int, Any]]


class GitHubError(Exception):
    pass


def github(method: str, path: str, token: str | None = None, body: Any = None) -> tuple[int, Any]:
    """Call the GitHub REST API; return (status, parsed JSON or None). Raise on errors other than 404."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, method=method, data=data)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "actions-auto-approve")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 404, None
        raise GitHubError(f"{method} {path}: {e.code} {e.read()[:300]!r}") from e


def verify_signature(secret: str, body: bytes, signature: str | None) -> bool:
    if not signature:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def matches(path: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, g) for g in globs)


def app_jwt(app_id: int | str, private_key: str, now: int | None = None) -> str:
    import jwt  # PyJWT; imported here so the pure functions import without it

    now = int(time.time()) if now is None else now
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": str(app_id)}, private_key, algorithm="RS256")


def installation_token(config: dict[str, Any], installation_id: int, api: Api = github) -> str:
    _, tok = api("POST", f"/app/installations/{installation_id}/access_tokens", app_jwt(config["id"], config["pem"]))
    return tok["token"]


def allowlist(repo: str, token: str, api: Api = github) -> list[str] | None:
    """Globs from the default branch's config file, or None when the repository has not opted in."""
    status, doc = api("GET", f"/repos/{repo}/contents/{CONFIG_PATH}", token)
    if status == 404 or not doc:
        return None
    paths = json.loads(base64.b64decode(doc["content"])).get("paths", [])
    return [p for p in paths if isinstance(p, str)] or None


def paged(api: Api, path: str, token: str, key: str | None = None, pages: int = 10) -> list[Any]:
    out: list[Any] = []
    sep = "&" if "?" in path else "?"
    for page in range(1, pages + 1):
        _, doc = api("GET", f"{path}{sep}per_page=100&page={page}", token)
        items = (doc or {}).get(key, []) if key else (doc or [])
        out += items
        if len(items) < 100:
            break
    return out


def changed_files(repo: str, base_sha: str, head_sha: str, token: str, api: Api = github) -> list[str] | None:
    """Every path the PR at `head_sha` adds, changes, removes or renames; None when too many to list."""
    _, cmp = api("GET", f"/repos/{repo}/compare/{base_sha}...{head_sha}", token)
    files = cmp.get("files", [])
    if len(files) >= MAX_FILES:
        return None
    paths = [f["filename"] for f in files]
    paths += [f["previous_filename"] for f in files if f.get("previous_filename")]
    return paths


def comment_once(repo: str, number: int, globs: list[str], token: str, api: Api = github) -> bool:
    comments = paged(api, f"/repos/{repo}/issues/{number}/comments", token)
    if any(MARKER in (c.get("body") or "") for c in comments):
        return False
    allowed = ", ".join(f"`{g}`" for g in globs)
    body = (
        f"🤖 CI for this pull request was approved automatically by [actions-auto-approve]({HOMEPAGE}): "
        f"every file it changes matches this repository's allowlist ({allowed}).\n\n{MARKER}"
    )
    api("POST", f"/repos/{repo}/issues/{number}/comments", token, {"body": body})
    return True


def sweep(repo: str, token: str, api: Api = github) -> dict[str, Any]:
    """Approve every waiting fork PR run in `repo` whose PR changes only allowlisted files."""
    globs = allowlist(repo, token, api)
    if globs is None:
        return {"repo": repo, "configured": False}
    runs = paged(api, f"/repos/{repo}/actions/runs?status=action_required", token, key="workflow_runs", pages=3)
    if not runs:
        return {"repo": repo, "configured": True, "approved": [], "skipped": []}
    pulls = paged(api, f"/repos/{repo}/pulls?state=open", token)
    by_head = {((p["head"].get("repo") or {}).get("full_name"), p["head"]["sha"]): p for p in pulls}
    approved: list[int] = []
    skipped: list[dict[str, Any]] = []
    verdicts: dict[tuple[str, str], str | None] = {}  # (base sha, head sha) -> refusal reason or None
    commented: set[int] = set()
    for run in runs:
        rid = run["id"]
        if run.get("event") != "pull_request":
            skipped.append({"run": rid, "reason": f"event {run.get('event')}"})
            continue
        pr = by_head.get(((run.get("head_repository") or {}).get("full_name"), run["head_sha"]))
        if pr is None:
            skipped.append({"run": rid, "reason": "no open pull request at this head"})
            continue
        key = (pr["base"]["sha"], run["head_sha"])
        if key not in verdicts:
            files = changed_files(repo, *key, token, api)
            if files is None:
                verdicts[key] = f"{MAX_FILES} or more changed files"
            else:
                outside = [f for f in files if not matches(f, globs)]
                verdicts[key] = f"changes {', '.join(outside[:5])}" if outside else None
        if verdicts[key]:
            skipped.append({"run": rid, "pr": pr["number"], "reason": verdicts[key]})
            continue
        api("POST", f"/repos/{repo}/actions/runs/{rid}/approve", token)
        approved.append(rid)
        if pr["number"] not in commented:
            comment_once(repo, pr["number"], globs, token, api)
            commented.add(pr["number"])
    return {"repo": repo, "configured": True, "approved": approved, "skipped": skipped}


def handle_webhook(
    config: dict[str, Any], event: str, signature: str | None, body: bytes, api: Api = github
) -> tuple[int, dict[str, Any]]:
    if not verify_signature(config["webhook_secret"], body, signature):
        return 401, {"error": "bad signature"}
    payload = json.loads(body)
    if event == "ping":
        return 200, {"pong": True}
    if event not in ("pull_request", "workflow_run") or "repository" not in payload:
        return 200, {"ignored": event}
    token = installation_token(config, payload["installation"]["id"], api)
    return 200, sweep(payload["repository"]["full_name"], token, api)


def manifest() -> dict[str, Any]:
    return {
        "name": "actions-auto-approve",
        "url": HOMEPAGE,
        "hook_attributes": {"url": ENDPOINT, "active": True},
        "redirect_url": ENDPOINT,
        "public": False,
        "default_permissions": {"actions": "write", "contents": "read", "pull_requests": "write"},
        "default_events": ["pull_request", "workflow_run"],
    }


def setup_page() -> str:
    m = html.escape(json.dumps(manifest()), quote=True)
    return (
        "<!DOCTYPE html><html><body><p>Create the actions-auto-approve GitHub App:</p>"
        '<form id="f" method="post" action="https://github.com/settings/apps/new">'
        f'<input type="hidden" name="manifest" value="{m}"><button>Create on GitHub</button></form>'
        "</body></html>"
    )


def convert(code: str, api: Api = github) -> dict[str, Any]:
    """Exchange the manifest code for the app's credentials; refuse an app another account owns."""
    if not code.replace("-", "").replace("_", "").isalnum():
        raise ValueError("malformed code")
    _, app = api("POST", f"/app-manifests/{code}/conversions")
    if (app.get("owner") or {}).get("login") != OWNER:
        raise PermissionError(f"app owned by {(app.get('owner') or {}).get('login')!r}, not {OWNER!r}")
    return {k: app[k] for k in ("id", "slug", "html_url", "pem", "webhook_secret")}


def _keyring() -> Any:
    os.environ.setdefault("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/dbus-www-data.socket")
    import keyring

    return keyring


def load_config() -> dict[str, Any] | None:
    raw = _keyring().get_password(KEYRING_SERVICE, KEYRING_NAME)
    return json.loads(raw) if raw else None


def save_config(config: dict[str, Any]) -> None:
    _keyring().set_password(KEYRING_SERVICE, KEYRING_NAME, json.dumps(config))


def respond(status: int, body: Any, content_type: str = "application/json") -> None:
    text = body if isinstance(body, str) else json.dumps(body)
    sys.stdout.write(f"Status: {status}\r\nContent-Type: {content_type}\r\n\r\n{text}\n")


def cgi_main() -> None:
    method = os.environ.get("REQUEST_METHOD", "GET")
    query = urllib.parse.parse_qs(os.environ.get("QUERY_STRING", ""), keep_blank_values=True)
    config = load_config()
    if method == "POST":
        if config is None:
            return respond(503, {"error": "not configured"})
        body = sys.stdin.buffer.read(int(os.environ.get("CONTENT_LENGTH") or 0))
        event = os.environ.get("HTTP_X_GITHUB_EVENT", "")
        try:
            status, result = handle_webhook(config, event, os.environ.get("HTTP_X_HUB_SIGNATURE_256"), body)
        except GitHubError as e:
            status, result = 502, {"error": str(e)}
        return respond(status, result)
    if "setup" in query or "code" in query:
        if config is not None:
            return respond(409, {"error": "already configured", "app": config["slug"]})
        if "setup" in query:
            return respond(200, setup_page(), "text/html")
        try:
            new = convert(query["code"][0])
        except (ValueError, PermissionError, GitHubError) as e:
            return respond(403, {"error": str(e)})
        save_config(new)
        install = html.escape(new["html_url"] + "/installations/new")
        return respond(200, f'<p>Created. <a href="{install}">Install it on your repositories</a>.</p>', "text/html")
    if config is None:
        return respond(200, {"configured": False, "setup": ENDPOINT + "?setup"})
    return respond(200, {"configured": True, "app": config["slug"], "html_url": config["html_url"]})


if __name__ == "__main__":
    cgi_main()
