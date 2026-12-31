# AI Agents Context for secrets-rotation

AWS Secrets Manager rotation Lambdas (Python 3.13) and the Terraform modules that deploy them. Secrets rotate inside
AWS, next to the secrets, never through CI. The repository is public.

## Architecture

Domain-Driven Design with an inward dependency rule. The full description is in
[`docs/architecture.md`](docs/architecture.md); these rules are mandatory:

- `src/secrets_rotation/domain/`: rotation steps, version stages, value objects, errors, and ports (`SecretStore`,
  `CredentialIssuer`). Depends on the standard library only: no boto3, no HTTP, no environment variables.
- `src/secrets_rotation/application/`: the `RotateSecret` use case (the four Secrets Manager steps). Depends on the
  domain only; never imports infrastructure.
- `src/secrets_rotation/infrastructure/`: adapters that implement domain ports (`aws`, `cloudflare`, random value).
- `src/secrets_rotation/interfaces/`: Lambda entrypoints. Thin: map the rotation event to the use case, nothing else.
- `src/secrets_rotation/composition/`: one composition root per rotator; the only place that builds concrete adapters
  and reads environment configuration.
- `terraform/rotator` and `terraform/bootstrap`: never move or rename them; other repositories reference them by git
  ref.
- The import-linter contracts in `pyproject.toml` and `tests/architecture/` enforce the dependency rule. Never weaken
  either to make a change pass.

## Security

- Never log, raise in an exception message, or return a secret value. Log the secret id, step, and version id only.
  Errors from AWS or third-party APIs keep only the error code and message.
- Tests prove it: every rotator and step has a test with a sentinel secret value asserting it appears in no log
  record, exception message, or return value, failure paths included.
- Runtime dependencies: the standard library plus the boto3 the Lambda runtime provides. Do not add runtime
  dependencies; `[project] dependencies` stays empty.
- Public repository: no account IDs, real secret names or ARNs, tokens, or company internals in code, tests, fixtures,
  docs, commit messages, or pull requests. Use placeholders (`123456789012`, `example/secret`).

## Development

Python 3.13 and the pinned `dev` dependency group (pip 25.1 or later):

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install --group dev
. .venv/bin/activate
```

In the AI workflows the install command already created `.venv`; use `.venv/bin/<tool>` or activate it.

## Validation

The same commands as the `Quality / python` and `Quality / terraform` jobs of
`.github/workflows/quality-checks.yml`:

```bash
ruff check .
ruff format --check .
PYTHONPATH=src lint-imports
pytest --cov --cov-report=term-missing

terraform fmt -check -recursive terraform
terraform -chdir=terraform/rotator init -backend=false -input=false && terraform -chdir=terraform/rotator validate
terraform -chdir=terraform/bootstrap init -backend=false -input=false && terraform -chdir=terraform/bootstrap validate
terraform -chdir=terraform/bootstrap test
```

- Statement and branch coverage must stay at 95% or higher (`fail_under = 95`, `branch = true` in `pyproject.toml`).
- Tests never call real AWS or third-party APIs: use fakes, `botocore.stub.Stubber`, or a fake `urllib` opener.
- Every behavior change ships with tests. A new adapter, step, or error path needs tests for success, upstream
  errors, malformed responses, and configuration errors.

## Conventions

- English for code, comments, docs, commit messages, and pull requests.
- Commit messages: `feat|fix|chore|docs|refactor|test|style: <summary>`, lowercase, under 50 characters.
- Ruff formats and lints with a line length of 120.
- Never edit `.github/workflows/**` from an agent run: the agent App has no Workflows permission, and workflow
  changes are made by a person.
- Keep changes minimal and focused.

## Releases

Every pull request into `main` adds exactly one `CHANGELOG.md` entry headed `## vMAJOR.MINOR.PATCH`, as its first
release heading (the `Quality / release-note` check). Merging it creates the matching tag and GitHub release
(`release-orchestrator.yml`); nothing is deployed, consumers pin the Terraform modules by tag.

## AI pull-request loop

Shared `fbrissi/github-actions` workflows (`@v4`, with the `ai-skills` version it installs by default). There is no QA stage: the repository has no
UI or test environment, so the review alone drives the loop.

- On each non-draft pull request push that passes Quality Checks, `quality-checks.yml` dispatches `code-review.yml`
  on `main`. After the review is published, `code-review.yml` dispatches `merge-decision.yml`.
- `pr-feedback.yml` turns each review into a `pr-fix.yml` dispatch (changes requested or comments) or a
  `merge-decision.yml` dispatch (approved).
- PR Fix runs on `release/`, `hotfix/`, and `bugfix/` branches or with the `ai:auto-fix` label, at most 3 passes
  before `ai:needs-human`. Merge Decision has `auto-merge: false`: it rates the risk and holds, and a person merges.
- `ai-dependency-update.yml` runs the shared `dependency-update` task weekly (profile
  [`docs/ai/dependency-updates.md`](docs/ai/dependency-updates.md)).
- `ai-resume.yml` (`/ai-resume [stage] [instructions]` comment by a person with write access) restarts a stage that
  stopped for a human.
- `branch-update.yml` (by hand) and `branch-update-command.yml` (`/branch-update` comment) bring a branch up to date
  after a safe read-only agent review, never forced.
- One App (`AGENT_APP_*`) reviews, fixes, and rates, in the `code-review` environment. Model variables: `AI_HARNESS`,
  `CLAUDE_MODEL`, `CLAUDE_EFFORT`, `OPENCODE_MODEL`, `OPENCODE_VARIANT`, and their `_<STAGE>` overrides.
- The AI workflows use `fbrissi/github-actions@v4` and read their credentials from AWS Secrets Manager through GitHub
  OIDC, split by job: `AI_MODELS_ROLE_ARN`/`AI_MODELS_SECRET_ID` (model tokens, for the agent jobs),
  `AI_APPS_ROLE_ARN`/`AI_APPS_SECRET_ID` (App private keys, only for publish jobs in the `ai-publish` environment), and
  `AI_TASK_ROLE_ARN`/`AI_TASK_SECRET_ID` with `TASK_APP_CLIENT_ID` (the task App the dependency-update agent holds, in
  the `ai-task` environment). `ai-publish` and `ai-task` deploy only from `main`. GitHub holds no secret; never add one
  to a workflow.
