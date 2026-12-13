#!/usr/bin/python3
"""GitHub App webhook that approves fork pull request workflow runs touching only allowlisted files.

An HTTP server (``python actions_auto_approve.py``, port ``$PORT``, default 5000), deployed as the
Dokku app ``autoapprove`` at https://autoapprove.gakoy.com (see README.md).

- ``GET /``            JSON status: whether the app is configured.
- ``GET /?setup``      starts GitHub's App manifest flow (only while nothing is configured).
- ``GET /?code=...``   manifest flow callback: stores the app's credentials in the keyring.
- ``POST /``           webhook deliveries (HMAC-SHA256 verified).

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
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

API = "https://api.github.com"
ENDPOINT = "https://autoapprove.gakoy.com/"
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
        f"🤖 CI for this pull request was approved automatically by [actions-auto-approve]({ENDPOINT}): "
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
    if event in ("installation", "installation_repositories") and payload.get("action") in ("created", "added"):
        # sweep right away, instead of leaving runs that already wait until the next PR event
        repos = [r["full_name"] for r in payload.get("repositories") or payload.get("repositories_added") or []]
        token = installation_token(config, payload["installation"]["id"], api)
        return 200, {"sweeps": [sweep(repo, token, api) for repo in repos]}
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
    import keyring  # Secret Service over D-Bus: $DBUS_SESSION_BUS_ADDRESS must point at the bus

    return keyring


def load_config() -> dict[str, Any] | None:
    raw = _keyring().get_password(KEYRING_SERVICE, KEYRING_NAME)
    return json.loads(raw) if raw else None


def save_config(config: dict[str, Any]) -> None:
    _keyring().set_password(KEYRING_SERVICE, KEYRING_NAME, json.dumps(config))


Response = tuple[int, str, Any]  # status, content type, body (str, or JSON-serializable)


def handle(
    method: str,
    query: str,
    headers: Any,
    body: bytes,
    load: Callable[[], dict[str, Any] | None] = load_config,
    save: Callable[[dict[str, Any]], None] = save_config,
    api: Api = github,
) -> Response:
    """One HTTP request, transport-free: `headers` is any mapping with .get()."""
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    config = load()
    if method == "POST":
        if config is None:
            return 503, "application/json", {"error": "not configured"}
        try:
            status, result = handle_webhook(
                config, headers.get("X-GitHub-Event", ""), headers.get("X-Hub-Signature-256"), body, api
            )
        except GitHubError as e:
            status, result = 502, {"error": str(e)}
        return status, "application/json", result
    if method != "GET":
        return 405, "application/json", {"error": "method not allowed"}
    if "setup" in params or "code" in params:
        if config is not None:
            return 409, "application/json", {"error": "already configured", "app": config["slug"]}
        if "setup" in params:
            return 200, "text/html", setup_page()
        try:
            new = convert(params["code"][0], api)
        except (ValueError, PermissionError, GitHubError) as e:
            return 403, "application/json", {"error": str(e)}
        save(new)
        install = html.escape(new["html_url"] + "/installations/new")
        return 200, "text/html", f'<p>Created. <a href="{install}">Install it on your repositories</a>.</p>'
    if "text/html" in (headers.get("Accept") or ""):  # a browser, e.g. following the link in a PR comment
        return 200, "text/html", landing_page()
    if config is None:
        return 200, "application/json", {"configured": False, "setup": ENDPOINT + "?setup"}
    return 200, "application/json", {"configured": True, "app": config["slug"], "html_url": config["html_url"]}


def landing_page() -> str:
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>actions-auto-approve</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40em;margin:3em auto;padding:0 1em;color:#222}}
code{{background:#f3f3f3;padding:0 .2em}}</style></head><body>
<h1>actions-auto-approve</h1>
<p>A GitHub App that clicks <em>Approve and run</em> for you, only when it is safe.</p>
<p>GitHub holds back the workflow runs of fork pull requests from first-time contributors until a maintainer
approves them. This app approves a waiting run when <strong>every file the pull request changes matches the
repository's allowlist</strong>, and says so once in a comment. Any other pull request (code, workflows,
anything outside the allowlist) still waits for a human.</p>
<p>A repository opts in with <code>{CONFIG_PATH}</code> on its default branch, for example
<code>{{"paths": ["data.json"]}}</code>. The file is always read from the default branch, so a pull request
cannot widen it.</p>
<p>Source, documentation and license (MIT): <a href="{HOMEPAGE}">{HOMEPAGE}</a></p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "actions-auto-approve"

    def _serve(self, method: str) -> None:
        path, _, query = self.path.partition("?")
        if path != "/":
            status, ctype, body = 404, "application/json", {"error": "not found"}
        else:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 25 * 1024 * 1024:  # GitHub caps payloads at 25 MB
                status, ctype, body = 413, "application/json", {"error": "too large"}
            else:
                status, ctype, body = handle(method, query, self.headers, self.rfile.read(length))
        data = (body if isinstance(body, str) else json.dumps(body)).encode() + b"\n"
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            # GitHub stops waiting after 10 s; a slow sweep has still done its work
            self.log_message("client gone before the response: %s", data[:300].decode(errors="replace"))

    def do_GET(self) -> None:
        self._serve("GET")

    def do_POST(self) -> None:
        self._serve("POST")


def serve(port: int) -> None:
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    serve(int(os.environ.get("PORT", "5000")))
