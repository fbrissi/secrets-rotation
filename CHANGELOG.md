# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## v0.1.0

- Rotation flow shared by every rotator (Secrets Manager four steps, `AWSPENDING` promoted only after its test).
- Rotators: `random_value`, `iam_access_key` (two-key rotation), and `cloudflare_token` (new token with the same
  policies through a minter token, or roll in place).
- Terraform module `terraform/rotator` that packages and deploys one rotator with a least-privilege role.
