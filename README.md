# actions-auto-approve

A GitHub App that clicks "Approve and run" for you, only when it is safe.

GitHub holds back workflow runs of fork pull requests from first-time contributors until a
maintainer approves them, and the policy can't be turned off. That's right for code: an approved
run executes the PR's code on GitHub's runners. For a data repository, where most PRs change only
a data file, it only slows feedback down.

This app approves a waiting run when **every file the pull request changes matches the
repository's allowlist**, and comments once on the pull request to say so. Any other pull request
(code, workflows, a renamed file from outside the allowlist, 300 or more files) still waits for a
human.

## Opting a repository in

Install the app on the repository, then commit `.github/actions-auto-approve.json` to its default
branch:

```json
{"paths": ["crawler-user-agents.json"]}
```

`paths` are `fnmatch` globs, matched case-sensitively against full paths (`*` also matches `/`).
The file is always read from the default branch, so a pull request cannot widen it. Without it,
the app does nothing in that repository.

## How it works

On each `pull_request` or `workflow_run` webhook, and when it is installed on a repository, the app lists the repository's runs with status
`action_required`, finds each run's open pull request by head repository and head sha (fork runs
carry an empty `pull_requests`), lists the files that head changes against the PR's base with the
compare API, and approves the run if all of them, including the old names of renamed files, are
allowlisted. Each webhook sweeps the whole repository, so a run created after its webhook is
approved on the next delivery.

## Deployment

The Dokku app `autoapprove` on rootmab, served at `https://autoapprove.gakoy.com/` (Dockerfile;
`git push dokku main` with remote `dokku@rootmab:autoapprove`). The container runs
`actions_auto_approve.py` as an HTTP server on `$PORT`.

    GET  /           {"configured": true, "app": "<slug>", ...}
    GET  /           (Accept: text/html) a page explaining the app; the PR comment links here
    GET  /?setup     starts the App manifest flow (until an app is configured)
    GET  /?code=..   manifest callback; stores the credentials
    POST /           webhook (X-Hub-Signature-256 verified)

The app is created by GitHub's manifest flow, sent by the server itself: open `/?setup` in a
browser logged in as `monperrus`, confirm on GitHub, and GitHub redirects back with a one-time code
that the server exchanges for the app id, private key and webhook secret. These go straight into
rootmab's www-data Secret Service (service `login2`, name `actions-auto-approve`), reached through
the host socket `/tmp/dbus-www-data.socket` mounted at `/run/dbus-www-data.socket`; the container
runs as uid 33 (www-data) because that bus accepts only that uid. They never leave the server. The
callback refuses an app owned by any other account, and does nothing once an app is configured.
To start over, delete that keyring entry.

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run mypy actions_auto_approve.py
```

## License

MIT
