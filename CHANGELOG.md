# Changelog

All notable changes to this project are documented here. Release versions follow
[Semantic Versioning](https://semver.org/).

## v0.2.2

- CI: `/ai-resume` in a pull request or issue comment restarts an AI stage that stopped for a human, as its handoff
  comment already suggests. The modules do not change.

## v0.2.1

- CI: the shared workflows move to `fbrissi/github-actions@v4`, where the recorded verdict of the code review decides
  instead of its stars. PR Fix grants `actions: read` and PR Feedback `pull-requests: write`, Merge Decision and PR Fix
  declare that there is no QA (`qa-check-name: ""`), and the reviewer reads the installed Python packages. The modules do
  not change.
- CI: Dependabot ignores major updates of `fbrissi/github-actions`, so a major is adopted by hand.
- Development tools: boto3 1.45.3 (tests only; the Lambda runtime provides its own), import-linter 2.18, and ruff 0.17.8.

## v0.2.0

- Rotators: `random_value`, `iam_access_key` (two-key rotation), and `cloudflare_token` (new token with the same
  policies through a minter token, or roll in place), over one rotation flow (the Secrets Manager four steps,
  `AWSPENDING` promoted only after its test).
- Terraform module `terraform/rotator` that packages the `src/secrets_rotation` package and deploys one rotator with
  a least-privilege role; the Lambda handler is `secrets_rotation.composition.<rotator>.lambda_handler`.
- Terraform module `terraform/bootstrap`: S3 state bucket with KMS, GitHub Actions OIDC provider, and plan and apply
  roles per repository for the `terraform.yml` workflow of `fbrissi/github-actions`, with each repository's state
  isolated from the others.
- Domain-Driven Design layout (`domain`, `application`, `infrastructure`, `interfaces`, `composition`) with the
  layer contracts enforced, 95%+ branch coverage, and secret-leak tests for every rotator and step.
- Security: in `terraform/bootstrap` only the apply role reads `terraform/<owner>/<name>`; the plan role, which pull
  requests can assume, reads its own `terraform/<owner>/<name>/plan` (`plan_env_secret`) and gets no AWS policy by
  default (`plan_policy_arns` was `ReadOnlyAccess`). `terraform/rotator` lets Secrets Manager invoke it only for the
  listed secrets (`source_arn`).

## v0.1.2

- AI workflows read their credentials split by job (`fbrissi/github-actions` v3.4): model tokens for the agent jobs,
  App keys only for publish jobs in `ai-publish`, and a task App key for the dependency-update agent in `ai-task`
  (variables `AI_MODELS_*`, `AI_APPS_*`, `AI_TASK_*`, `TASK_APP_CLIENT_ID`). The agent jobs no longer read App keys.

## v0.1.1

- AI workflows move to `fbrissi/github-actions@v3` and read their credentials from AWS Secrets Manager through GitHub
  OIDC (`AI_SECRETS_ROLE_ARN`, `AI_SECRETS_ID` variables) instead of GitHub secrets.

## v0.1.0

- Repository tooling: Python 3.13 project configuration (ruff, pytest, 95% statement and branch coverage, import-linter
  layer contracts), Quality Checks for Python and Terraform, the release-note check and release on merge, Dependabot,
  the AI code review, fix, merge decision, branch update, and dependency update workflows, and the agent and
  architecture guidelines.
