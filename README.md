# secrets-rotation

AWS Secrets Manager rotation Lambdas and the Terraform modules that deploy them. Secrets rotate inside AWS, next to the
secrets, never through CI: Terraform manages the secret containers and the rotation schedules, never the values.

## Rule

- Secrets live only in AWS Secrets Manager. CI and repositories hold only non-sensitive values (role ARNs, secret
  IDs).
- Terraform never stores a secret value in state or plan: values are created by these Lambdas or seeded through
  write-only arguments (`secret_string_wo`).
- Consumers read secrets at run time (External Secrets Operator, Lambda, CI through OIDC).

## Rotators

Every rotator follows the Secrets Manager four-step flow (`createSecret`, `setSecret`, `testSecret`,
`finishSecret`). The new value is stored as `AWSPENDING` and becomes `AWSCURRENT` only after its test passes, so a
failed rotation never replaces the value consumers read. Secret values are JSON objects; keys a rotator does not own
are kept.

| Rotator | Secret shape | What it does |
|---|---|---|
| `random_value` | Any JSON object | Regenerates the keys in `rotate_keys` with `GetRandomPassword`. |
| `iam_access_key` | `{"user", "access_key_id", "secret_access_key"}` | Creates a new access key, tests it with `sts:GetCallerIdentity`, promotes it, and keeps the previous key until the next rotation (IAM allows two). |
| `cloudflare_token` | `{"token_id", "token", "account_id"?}` | Creates a new token with the same policies through a minter token, tests it, promotes it, and deletes the token from two rotations ago. Without `account_id` it handles user tokens. With `"mode": "roll"` the token rolls its own value in place: use it for the minter token, which only the Lambda uses. |

Credentials with no rotation API (GitHub App private keys, Sentry user tokens, DigitalOcean tokens) stay manual.

The code is one Python package, `src/secrets_rotation`, laid out by Domain-Driven Design layers (domain, application,
infrastructure, interfaces, composition; see [docs/architecture.md](docs/architecture.md)). Each rotator has one
composition root, and its Lambda handler is `secrets_rotation.composition.<rotator>.lambda_handler`.

## Usage

```hcl
module "deploy_token_rotator" {
  source = "github.com/fbrissi/secrets-rotation//terraform/rotator?ref=v0.2.0"

  name              = "rotate-cloudflare-deploy-token"
  rotator           = "cloudflare_token"
  secret_arns       = [aws_secretsmanager_secret.cloudflare_deploy.arn]
  minter_secret_arn = aws_secretsmanager_secret.cloudflare_minter.arn
}

resource "aws_secretsmanager_secret_rotation" "cloudflare_deploy" {
  secret_id           = aws_secretsmanager_secret.cloudflare_deploy.id
  rotation_lambda_arn = module.deploy_token_rotator.function_arn

  rotation_rules {
    schedule_expression = "rate(30 days)"
  }
}
```

The first value of a secret is either set once by hand (`aws secretsmanager put-secret-value`) or seeded with
`aws_secretsmanager_secret_version.secret_string_wo` from an `ephemeral` resource, so it never reaches the state.

The module zips the whole `src/secrets_rotation` package (without `__pycache__` or compiled files), so every rotator
ships the shared code, and points the Lambda handler at `secrets_rotation.composition.<rotator>.lambda_handler`. It
sets `ROTATE_KEYS`, `VALUE_LENGTH`, and `EXCLUDE_PUNCTUATION` for `random_value`, and `MINTER_SECRET_ID` for
`cloudflare_token`.

### Module inputs

| Input | Default | Description |
|---|---|---|
| `name` | required | Lambda function and IAM role name. |
| `rotator` | required | `random_value`, `iam_access_key`, or `cloudflare_token`. |
| `secret_arns` | required | Secrets the Lambda may read and rotate. |
| `kms_key_arns` | `[]` | Customer managed KMS keys of those secrets. |
| `rotate_keys` | `[]` | `random_value`: keys to regenerate. |
| `value_length` | `48` | `random_value`: length of generated values. |
| `exclude_punctuation` | `true` | `random_value`: letters and digits only. |
| `iam_user_arns` | `[]` | `iam_access_key`: users whose keys the Lambda manages. |
| `minter_secret_arn` | `""` | `cloudflare_token`: secret with the minter token (`{"token": "..."}`). |
| `log_retention_days` | `90` | CloudWatch log retention. |
| `log_kms_key_arn` | `""` | KMS key of the log group. |
| `permissions_boundary_arn` | `""` | Permissions boundary of the Lambda role. |
| `tags` | `{}` | Tags. |

Outputs: `function_arn`, `role_arn`. Requires Terraform 1.11 or later. The package is built from this repository at
the pinned ref, so no release artifact is downloaded.

## Terraform backend bootstrap

`terraform/bootstrap` prepares one AWS account for the `terraform.yml` workflow of `fbrissi/github-actions`: the S3
state bucket and its KMS key, the GitHub Actions OIDC provider, and one plan role and one apply role per repository.

```hcl
module "bootstrap" {
  source = "github.com/fbrissi/secrets-rotation//terraform/bootstrap?ref=v0.2.0"

  name              = "acme-terraform"
  state_bucket_name = "acme-terraform-state"

  repositories = {
    "acme/infra" = {
      roots             = ["org", "network"]
      apply_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]
    }
  }
}
```

- **State:** versioned bucket with SSE-KMS (bucket key), public access blocked, TLS only, and objects written with
  any encryption but `aws:kms` denied. Saved plans under `plans/` expire after `plan_retention_days`; previous state
  versions after `noncurrent_version_retention_days`. The bucket has `prevent_destroy`.
- **Plan role:** trusts `pull_request` and the default branch (comments run there) of its repository. It reads the
  state, writes its lock files and saved plans, and never writes the state. No AWS policy by default: give it `plan_policy_arns` for what the plan must read.
- **Apply role:** trusts only the environments `terraform-<root>` of its repository, so the environment's protection
  rules guard every apply. It writes the state and reads and deletes saved plans. Give it `apply_policy_arns`.
- **Isolation:** with several repositories in one bucket, the bucket policy denies each repository's `state/` and
  `plans/` prefixes to the roles of the others, even when `ReadOnlyAccess` or `AdministratorAccess` would allow them.
- **Provider credentials:** `env_secret = true` creates the empty secret `terraform/<owner>/<name>`, read only by the
  apply role. `plan_env_secret = true` creates `terraform/<owner>/<name>/plan`, read only by the plan role, for
  read-only credentials: the plan role trusts pull requests, so it never reads the apply credentials. Set each value by hand to a JSON object of environment variables (`{"TF_VAR_cloudflare_api_token": "..."}`);
  the workflow exports them masked. Declare those variables `ephemeral = true` so they stay out of the saved plan.
- **Other accounts:** an account that only runs roots (no bucket) uses `create_state_backend = false` and
  `state_kms_key_arn`; the backend account grants its roles with `external_principals`.

The `github_variables` output lists, per repository, the variables the workflow reads (`TF_STATE_BUCKET`,
`TF_STATE_REGION`, `TF_STATE_KMS_KEY_ID`, `TF_PLAN_ROLE_ARN`, `TF_APPLY_ROLE_ARN`, `TF_APPLY_ENV_SECRET_ID` with `env_secret`, and
`TF_PLAN_ENV_SECRET_ID` with `plan_env_secret`); none is a secret.
`TF_STATE_KMS_KEY_ID` is required: without it the backend asks for SSE-S3, which the bucket denies.

### First apply

The bootstrap creates the backend it would be stored in, so its first apply is local, with administrator credentials
(SSO), and its state moves into the bucket afterwards:

```bash
terraform init && terraform apply
# add backend "s3" {} to the configuration, then:
terraform init -migrate-state \
  -backend-config="bucket=<state_bucket_name>" \
  -backend-config="key=state/bootstrap/<account>.tfstate" \
  -backend-config="region=<region>" \
  -backend-config="kms_key_id=<state_kms_key_arn>" \
  -backend-config="encrypt=true" -backend-config="use_lockfile=true"
```

Keep the bootstrap outside the workflow: its apply role could otherwise rewrite its own trust. Later changes are local
applies too.

### Limits

- The plan role runs the code of the pull request and can write any saved plan of its repository. A collaborator with
  write access can already apply their own pull request, so approvals (`required-approvals`) are what protect another
  pull request's plan; review who has write access.
- The roles trust the default `repo:<owner>/<name>:...` subjects and, with `owner_id` and `repository_id`, the
  immutable `repo:<owner>@<owner_id>/<name>@<repository_id>:...` ones. Other customized subject claims need their
  own trust.

## Security

- The Lambdas never log, raise, or return secret values; errors from AWS and third-party APIs keep only the status,
  error code, and message. Tests prove it for every rotator and step with a sentinel value.
- Each Lambda role can read and write only the secrets it rotates, plus what its rotator needs (`iam_user_arns`,
  the minter secret).
- No dependencies beyond the Lambda runtime (Python 3.13 with boto3).

## Development

See [AGENTS.md](AGENTS.md) for the rules, commands, and conventions, and [docs/architecture.md](docs/architecture.md)
for the layers. In short:

```bash
python3.13 -m venv .venv && .venv/bin/python -m pip install --upgrade pip && .venv/bin/python -m pip install --group dev
. .venv/bin/activate
ruff check . && ruff format --check .
PYTHONPATH=src lint-imports
pytest --cov --cov-report=term-missing
terraform fmt -check -recursive terraform
terraform -chdir=terraform/rotator init -backend=false && terraform -chdir=terraform/rotator validate
terraform -chdir=terraform/bootstrap init -backend=false && terraform -chdir=terraform/bootstrap test
```
