# Dependency updates

Profile of the fbrissi/ai-skills `dependency-updates` skill for this repository, run weekly by
`.github/workflows/ai-dependency-update.yml`.

## Scope
- Ecosystems: pip, terraform
- Directories: pip: / (the `dev` dependency group of `pyproject.toml`); terraform: /terraform/bootstrap, /terraform/rotator
- Bots: dependabot   # one grouped PR, branch dependabot/dependencies-*, Monday 09:00 America/Sao_Paulo
- Outdated: none

## Branches and PR
- Base branch: main
- Security updates (high or critical advisory, or a `severity:critical` label) go to `hotfix/dependency-updates-{date}` with a PR into `main` and its `CHANGELOG.md` release: **merging it creates the release tag**.
- The rest go to `bugfix/dependency-updates-{date}` with a PR into the oldest open `release/*` branch and no `CHANGELOG.md` change: they ship with that release. With no open `release/*` branch they wait for a later run, and the run report says since when.
- Open release for bugfixes: no   # this repository runs no delivery orchestration to complete a release the run would open
- Labels: dependencies

## Never update
- github-actions (`.github/workflows/**`): the agent's App token has no `Workflows` permission, so it cannot push workflow changes; leave those updates in the Dependabot PR for a person.
- Runtime dependencies: `[project] dependencies` stays empty; the Lambda runtime provides boto3.

## Hold
- Terraform providers: major versions stay with people (Dependabot ignores them too).

## Validation
- Checks: the Validation commands in `AGENTS.md` (`ruff check .`, `ruff format --check .`, `PYTHONPATH=src lint-imports`, `pytest --cov`, and the Terraform fmt, validate, and test commands).
- Release notes: only for the hotfix PR into `main` (a bugfix PR into `release/*` adds none): one new `## vX.Y.Z` section (next patch) at the top of `CHANGELOG.md`, as `AGENTS.md` (Releases) says.

## Schedule
- Dependabot runs Monday 09:00 America/Sao_Paulo (12:00 UTC); this run starts Monday 15:00 UTC.
