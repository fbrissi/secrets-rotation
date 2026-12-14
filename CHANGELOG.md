# Changelog

All notable changes to this project are documented here. Release versions follow
[Semantic Versioning](https://semver.org/).

## v0.1.1

- AI workflows move to `fbrissi/github-actions@v3` and read their credentials from AWS Secrets Manager through GitHub
  OIDC (`AI_SECRETS_ROLE_ARN`, `AI_SECRETS_ID` variables) instead of GitHub secrets.

## v0.1.0

- Repository tooling: Python 3.13 project configuration (ruff, pytest, 95% statement and branch coverage, import-linter
  layer contracts), Quality Checks for Python and Terraform, the release-note check and release on merge, Dependabot,
  the AI code review, fix, merge decision, branch update, and dependency update workflows, and the agent and
  architecture guidelines.
