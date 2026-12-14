# secrets-rotation

AWS Secrets Manager rotation Lambdas and a Terraform module to deploy them. Secrets rotate inside AWS, next to the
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

## Usage

```hcl
module "deploy_token_rotator" {
  source = "github.com/fbrissi/secrets-rotation//terraform/rotator?ref=v0.1.0"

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

## Security

- The Lambdas never log secret values; errors from third-party APIs keep only the error messages.
- Each Lambda role can read and write only the secrets it rotates, plus what its rotator needs (`iam_user_arns`,
  the minter secret).
- No dependencies beyond the Lambda runtime (Python 3.13 with boto3).

## Development

```bash
python3 -m unittest discover -s tests -v
terraform -chdir=terraform/rotator init -backend=false && terraform -chdir=terraform/rotator validate
```
