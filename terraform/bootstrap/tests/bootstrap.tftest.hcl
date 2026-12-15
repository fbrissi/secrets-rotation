mock_provider "aws" {
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }

  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }

  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111111111111:key/state" }
  }

  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com" }
  }
}

variables {
  name              = "acme-terraform"
  state_bucket_name = "acme-terraform-state"
  repositories = {
    "acme/infra" = { roots = ["org", "network"], apply_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"] }
    "acme/site"  = { roots = ["main"], default_branch = "trunk", owner_id = "10", repository_id = "20", env_secret = true }
  }
  external_principals = {
    stacks = { repository = "acme/infra", role_arns = ["arn:aws:iam::222222222222:role/stacks-apply"] }
  }
}

run "trust" {
  command = plan

  assert {
    condition = jsondecode(aws_iam_role.plan["acme/site"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == [
      "repo:acme/site:pull_request",
      "repo:acme/site:ref:refs/heads/trunk",
      "repo:acme@10/site@20:pull_request",
      "repo:acme@10/site@20:ref:refs/heads/trunk",
    ]
    error_message = "Plan role must trust pull requests and the default branch only, in both subject formats."
  }

  assert {
    condition = jsondecode(aws_iam_role.apply["acme/infra"].assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == [
      "repo:acme/infra:environment:terraform-org",
      "repo:acme/infra:environment:terraform-network",
    ]
    error_message = "Apply role must trust only the root environments."
  }

  assert {
    condition     = aws_iam_role.apply["acme/infra"].name == "acme-terraform-acme-infra-apply"
    error_message = "Unexpected role name."
  }
}

run "env_secret" {
  command = plan

  assert {
    condition     = aws_secretsmanager_secret.env["acme/site"].name == "terraform/acme/site" && !contains(keys(aws_secretsmanager_secret.env), "acme/infra")
    error_message = "Only repositories with env_secret get a provider credentials secret."
  }

  assert {
    condition     = output.github_variables["acme/site"].TF_APPLY_ENV_SECRET_ID == "terraform/acme/site" && !contains(keys(output.github_variables["acme/infra"]), "TF_APPLY_ENV_SECRET_ID")
    error_message = "The apply secret name must be exported as a workflow variable."
  }

  assert {
    condition     = !contains(keys(output.github_variables["acme/site"]), "TF_PLAN_ENV_SECRET_ID") && length(aws_iam_role_policy.plan_env_secret) == 0
    error_message = "The plan role, which pull requests can assume, must never read the apply credentials."
  }

  assert {
    condition     = length(aws_iam_role_policy_attachment.plan) == 0
    error_message = "The plan role gets no AWS policy unless plan_policy_arns asks for one."
  }
}

run "plan_env_secret" {
  command = plan

  variables {
    repositories = {
      "acme/site" = { roots = ["main"], env_secret = true, plan_env_secret = true }
    }
  }

  override_resource {
    target          = aws_secretsmanager_secret.env["acme/site"]
    override_during = plan
    values          = { arn = "arn:aws:secretsmanager:us-east-1:111111111111:secret:terraform/acme/site-apply" }
  }

  override_resource {
    target          = aws_secretsmanager_secret.plan_env["acme/site"]
    override_during = plan
    values          = { arn = "arn:aws:secretsmanager:us-east-1:111111111111:secret:terraform/acme/site/plan-plan" }
  }

  assert {
    condition     = aws_secretsmanager_secret.plan_env["acme/site"].name == "terraform/acme/site/plan" && output.github_variables["acme/site"].TF_PLAN_ENV_SECRET_ID == "terraform/acme/site/plan"
    error_message = "plan_env_secret creates the plan secret and exports its name."
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.plan_env_secret["acme/site"].policy).Statement[0].Resource == aws_secretsmanager_secret.plan_env["acme/site"].arn && jsondecode(aws_iam_role_policy.apply_env_secret["acme/site"].policy).Statement[0].Resource == aws_secretsmanager_secret.env["acme/site"].arn
    error_message = "Each role reads only its own secret."
  }
}

run "plan_role_cannot_write_state" {
  command = plan

  assert {
    condition = alltrue([
      for statement in jsondecode(aws_iam_role_policy.plan_backend["acme/infra"].policy).Statement :
      !(contains(try(statement.Action, []), "s3:PutObject") && contains(statement.Resource, "arn:aws:s3:::acme-terraform-state/state/acme/infra/*"))
    ])
    error_message = "Plan role must not write the state."
  }
}

run "bucket_policy" {
  command = plan

  assert {
    condition = length([
      for statement in jsondecode(aws_s3_bucket_policy.state[0].policy).Statement : statement
      if startswith(statement.Sid, "IsolateRepository")
    ]) == 2
    error_message = "Each repository's prefixes must be denied to the other repositories."
  }

  assert {
    condition = contains(
      one([
        for statement in jsondecode(aws_s3_bucket_policy.state[0].policy).Statement : statement.Condition.ArnLike["aws:PrincipalArn"]
        if statement.Sid == "IsolateRepository1"
      ]),
      "arn:aws:iam::222222222222:role/stacks-apply",
    )
    error_message = "External roles of acme/infra must be denied acme/site."
  }

  assert {
    condition = anytrue([
      for statement in jsondecode(aws_s3_bucket_policy.state[0].policy).Statement :
      statement.Sid == "DenyInsecureTransport" && statement.Effect == "Deny"
    ])
    error_message = "Bucket must deny plain HTTP."
  }
}

run "roles_only_account" {
  command = plan

  variables {
    create_state_backend        = false
    state_kms_key_arn           = "arn:aws:kms:us-east-1:333333333333:key/shared"
    create_github_oidc_provider = false
    github_oidc_provider_arn    = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"
    external_principals         = {}
  }

  assert {
    condition     = length(aws_s3_bucket.state) == 0 && length(aws_kms_key.state) == 0
    error_message = "No backend must be created in a roles-only account."
  }

  assert {
    condition     = output.github_variables["acme/site"].TF_STATE_KMS_KEY_ID == "arn:aws:kms:us-east-1:333333333333:key/shared"
    error_message = "Roles-only accounts must point at the shared key."
  }
}
