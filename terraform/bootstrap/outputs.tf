output "state_bucket_name" {
  description = "State bucket."
  value       = var.state_bucket_name
}

output "state_kms_key_arn" {
  description = "KMS key of the state and saved plans."
  value       = local.kms_key_arn
}

output "github_oidc_provider_arn" {
  description = "GitHub Actions OIDC provider."
  value       = local.oidc_arn
}

output "plan_role_arns" {
  description = "Plan role per repository."
  value       = { for repository, role in aws_iam_role.plan : repository => role.arn }
}

output "apply_role_arns" {
  description = "Apply role per repository."
  value       = { for repository, role in aws_iam_role.apply : repository => role.arn }
}

output "github_variables" {
  description = "Repository variables the terraform.yml workflow of fbrissi/github-actions reads, per repository. None is a secret."
  value = {
    for repository in keys(local.roles) : repository => merge(
      {
        TF_STATE_BUCKET     = var.state_bucket_name
        TF_STATE_REGION     = data.aws_region.current.region
        TF_STATE_KMS_KEY_ID = local.kms_key_arn
        TF_PLAN_ROLE_ARN    = aws_iam_role.plan[repository].arn
        TF_APPLY_ROLE_ARN   = aws_iam_role.apply[repository].arn
      },
      contains(keys(aws_secretsmanager_secret.plan_env), repository) ? {
        TF_PLAN_ENV_SECRET_ID = aws_secretsmanager_secret.plan_env[repository].name
      } : {},
      contains(keys(aws_secretsmanager_secret.env), repository) ? {
        TF_APPLY_ENV_SECRET_ID = aws_secretsmanager_secret.env[repository].name
      } : {},
    )
  }
}
