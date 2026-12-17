# Changelog

All notable changes to this project are documented here. Release versions follow
[Semantic Versioning](https://semver.org/).

## v0.3.0

- Rotator `postgres_alternating_users`: PostgreSQL credentials alternating between two login roles (`_a` / `_b`) that
  act as a group role owning the objects. It sets the new password on the role not in use as a SCRAM-SHA-256
  verifier (never the clear text), optionally writes the per-user secret RDS Proxy reads, retries the login through
  the secret's host, and keeps the previous role valid until the next rotation. A first value without a password
  bootstraps the pair.
- PostgreSQL client in the standard library (TLS always on, `verify-full` by default; SCRAM-SHA-256, MD5), so the
  package keeps no runtime dependencies. Errors keep only the SQLSTATE.
- `terraform/rotator`: VPC placement (`subnet_ids`, `security_group_ids`), `timeout`, and the PostgreSQL inputs
  (`admin_secret_arn` read-only, `user_secret_arns` write-only, `user_suffixes`, `user_secret_id_format`, `ssl_mode`,
  `ssl_root_cert`, `test_timeout_seconds`).
- `SecretStore.put_current` for secrets a rotation keeps in sync without rotating them.
- Integration tests against a real PostgreSQL 18 over TLS, skipped unless `POSTGRES_ROTATION_TEST_HOST` is set.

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
