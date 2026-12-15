terraform {
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0"
    }
  }
}

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  bucket_arn   = "arn:${local.partition}:s3:::${var.state_bucket_name}"
  kms_key_arn  = var.create_state_backend ? aws_kms_key.state[0].arn : var.state_kms_key_arn
  oidc_arn     = var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : var.github_oidc_provider_arn
  github_token = "token.actions.githubusercontent.com"

  # Prefixes the workflow uses: state/<owner>/<name>/<root>.tfstate (plus .tflock) and plans/<owner>/<name>/...
  prefixes = {
    for repository in distinct(concat(keys(var.repositories), [for p in values(var.external_principals) : p.repository])) :
    repository => {
      state = "state/${repository}/"
      plans = "plans/${repository}/"
    }
  }

  roles = {
    for repository, config in var.repositories : repository => merge(config, {
      slug = lower(replace(repository, "/", "-"))
      subject_prefixes = concat(
        ["repo:${repository}"],
        config.owner_id == "" || config.repository_id == "" ? [] : [
          "repo:${split("/", repository)[0]}@${config.owner_id}/${split("/", repository)[1]}@${config.repository_id}"
        ],
      )
    })
  }

  plan_subjects = {
    for repository, config in local.roles : repository => flatten([
      for prefix in config.subject_prefixes : [
        "${prefix}:pull_request",
        "${prefix}:ref:refs/heads/${config.default_branch}",
      ]
    ])
  }

  apply_subjects = {
    for repository, config in local.roles : repository => flatten([
      for prefix in config.subject_prefixes : [
        for root in config.roots : "${prefix}:environment:${var.environment_prefix}${root}"
      ]
    ])
  }

  kms_actions = ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey"]

  # Plans may lock the state and write saved plans, never write the state itself.
  plan_s3_statements = {
    for repository in keys(local.roles) : repository => [
      {
        Sid      = "ListOwnPrefixes"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [local.bucket_arn]
        Condition = {
          StringLike = { "s3:prefix" = ["${local.prefixes[repository].state}*", "${local.prefixes[repository].plans}*"] }
        }
      },
      {
        Sid      = "ReadState"
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${local.bucket_arn}/${local.prefixes[repository].state}*"]
      },
      {
        Sid      = "LockState"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = ["${local.bucket_arn}/${local.prefixes[repository].state}*.tflock"]
      },
      {
        Sid      = "WritePlans"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = ["${local.bucket_arn}/${local.prefixes[repository].plans}*"]
      },
      {
        Sid      = "StateKey"
        Effect   = "Allow"
        Action   = local.kms_actions
        Resource = [local.kms_key_arn]
      },
    ]
  }

  apply_s3_statements = {
    for repository in keys(local.roles) : repository => [
      {
        Sid      = "ListOwnPrefixes"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [local.bucket_arn]
        Condition = {
          StringLike = { "s3:prefix" = ["${local.prefixes[repository].state}*", "${local.prefixes[repository].plans}*"] }
        }
      },
      {
        Sid      = "WriteState"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = ["${local.bucket_arn}/${local.prefixes[repository].state}*"]
      },
      {
        Sid      = "ConsumePlans"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:DeleteObject"]
        Resource = ["${local.bucket_arn}/${local.prefixes[repository].plans}*"]
      },
      {
        Sid      = "StateKey"
        Effect   = "Allow"
        Action   = local.kms_actions
        Resource = [local.kms_key_arn]
      },
    ]
  }

  assume_statements = {
    plan  = { for repository, config in local.roles : repository => config.plan_assume_role_arns }
    apply = { for repository, config in local.roles : repository => config.apply_assume_role_arns }
  }

  # Every role of this module and the external roles, by repository: the bucket policy denies each repository's
  # prefixes to the others, since ReadOnlyAccess or AdministratorAccess would otherwise reach every state.
  repository_principals = {
    for repository in keys(local.prefixes) : repository => concat(
      contains(keys(local.roles), repository) ? [
        "arn:${local.partition}:iam::${local.account_id}:role/${var.name}-${local.roles[repository].slug}-plan",
        "arn:${local.partition}:iam::${local.account_id}:role/${var.name}-${local.roles[repository].slug}-apply",
      ] : [],
      flatten([for p in values(var.external_principals) : p.role_arns if p.repository == repository]),
    )
  }

  other_principals = {
    for repository in keys(local.prefixes) : repository => flatten([
      for other, arns in local.repository_principals : arns if other != repository
    ])
  }

  isolation_statements = [
    for index, repository in sort(keys(local.prefixes)) : {
      Sid       = "IsolateRepository${index}"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
      Resource = [
        "${local.bucket_arn}/${local.prefixes[repository].state}*",
        "${local.bucket_arn}/${local.prefixes[repository].plans}*",
      ]
      Condition = { ArnLike = { "aws:PrincipalArn" = local.other_principals[repository] } }
    } if length(local.other_principals[repository]) > 0
  ]

  plan_attachments = merge([
    for repository, config in local.roles : {
      for arn in config.plan_policy_arns : "${repository}|${arn}" => { repository = repository, arn = arn }
    }
  ]...)

  apply_attachments = merge([
    for repository, config in local.roles : {
      for arn in config.apply_policy_arns : "${repository}|${arn}" => { repository = repository, arn = arn }
    }
  ]...)
}

# GitHub Actions OIDC

resource "aws_iam_openid_connect_provider" "github" {
  count = var.create_github_oidc_provider ? 1 : 0

  url            = "https://${local.github_token}"
  client_id_list = ["sts.amazonaws.com"]
  tags           = var.tags
}

# State backend

resource "aws_kms_key" "state" {
  count = var.create_state_backend ? 1 : 0

  description             = "Terraform state and saved plans (${var.state_bucket_name})"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:${local.partition}:iam::${local.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      }],
      length(var.external_principals) == 0 ? [] : [{
        Sid       = "ExternalStateRoles"
        Effect    = "Allow"
        Principal = { AWS = distinct(flatten([for p in values(var.external_principals) : p.role_arns])) }
        Action    = local.kms_actions
        Resource  = "*"
        Condition = { StringEquals = { "kms:ViaService" = "s3.${data.aws_region.current.region}.amazonaws.com" } }
      }],
    )
  })
  tags = var.tags
}

resource "aws_kms_alias" "state" {
  count = var.create_state_backend ? 1 : 0

  name          = "alias/${var.name}-state"
  target_key_id = aws_kms_key.state[0].key_id
}

resource "aws_s3_bucket" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = var.state_bucket_name
  tags   = var.tags

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_ownership_controls" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = aws_s3_bucket.state[0].id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket                  = aws_s3_bucket.state[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = aws_s3_bucket.state[0].id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = aws_s3_bucket.state[0].id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.state[0].arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = aws_s3_bucket.state[0].id

  rule {
    id     = "expire-saved-plans"
    status = "Enabled"

    filter {
      prefix = "plans/"
    }

    expiration {
      days = var.plan_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }
  }

  rule {
    id     = "keep-state-history"
    status = "Enabled"

    filter {
      prefix = "state/"
    }

    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_retention_days
    }
  }

  rule {
    id     = "abort-incomplete-uploads"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.state]
}

resource "aws_s3_bucket_policy" "state" {
  count = var.create_state_backend ? 1 : 0

  bucket = aws_s3_bucket.state[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [
        {
          Sid       = "DenyInsecureTransport"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:*"
          Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
          Condition = { Bool = { "aws:SecureTransport" = "false" } }
        },
        {
          Sid       = "DenyOtherEncryption"
          Effect    = "Deny"
          Principal = "*"
          Action    = "s3:PutObject"
          Resource  = "${local.bucket_arn}/*"
          Condition = {
            StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
            Null            = { "s3:x-amz-server-side-encryption" = "false" }
          }
        },
      ],
      local.isolation_statements,
      flatten([
        for label, principal in var.external_principals : [
          {
            Sid       = "External${replace(title(replace(label, "/[^A-Za-z0-9]+/", " ")), " ", "")}List"
            Effect    = "Allow"
            Principal = { AWS = principal.role_arns }
            Action    = "s3:ListBucket"
            Resource  = local.bucket_arn
            Condition = {
              StringLike = { "s3:prefix" = ["${local.prefixes[principal.repository].state}*", "${local.prefixes[principal.repository].plans}*"] }
            }
          },
          {
            Sid       = "External${replace(title(replace(label, "/[^A-Za-z0-9]+/", " ")), " ", "")}Objects"
            Effect    = "Allow"
            Principal = { AWS = principal.role_arns }
            Action    = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
            Resource = [
              "${local.bucket_arn}/${local.prefixes[principal.repository].state}*",
              "${local.bucket_arn}/${local.prefixes[principal.repository].plans}*",
            ]
          },
        ]
      ]),
    )
  })

  depends_on = [aws_s3_bucket_public_access_block.state]
}

# Plan and apply roles, one pair per repository

resource "aws_iam_role" "plan" {
  for_each = local.roles

  name                 = "${var.name}-${each.value.slug}-plan"
  description          = "Terraform plans of ${each.key} (pull requests and comments)."
  max_session_duration = var.max_session_duration
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_token}:aud" = "sts.amazonaws.com"
          "${local.github_token}:sub" = local.plan_subjects[each.key]
        }
      }
    }]
  })
  tags = var.tags

  lifecycle {
    precondition {
      condition     = length("${var.name}-${each.value.slug}-apply") <= 64
      error_message = "Role names of ${each.key} exceed 64 characters: shorten name."
    }
  }
}

resource "aws_iam_role" "apply" {
  for_each = local.roles

  name                 = "${var.name}-${each.value.slug}-apply"
  description          = "Terraform applies of ${each.key} (environments ${var.environment_prefix}<root> only)."
  max_session_duration = var.max_session_duration
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = local.oidc_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.github_token}:aud" = "sts.amazonaws.com"
          "${local.github_token}:sub" = local.apply_subjects[each.key]
        }
      }
    }]
  })
  tags = var.tags
}

resource "aws_iam_role_policy" "plan_backend" {
  for_each = local.roles

  name = "terraform-backend"
  role = aws_iam_role.plan[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      local.plan_s3_statements[each.key],
      length(local.assume_statements.plan[each.key]) == 0 ? [] : [{
        Sid      = "AssumeProviderRoles"
        Effect   = "Allow"
        Action   = ["sts:AssumeRole", "sts:TagSession"]
        Resource = local.assume_statements.plan[each.key]
      }],
    )
  })
}

resource "aws_iam_role_policy" "apply_backend" {
  for_each = local.roles

  name = "terraform-backend"
  role = aws_iam_role.apply[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      local.apply_s3_statements[each.key],
      length(local.assume_statements.apply[each.key]) == 0 ? [] : [{
        Sid      = "AssumeProviderRoles"
        Effect   = "Allow"
        Action   = ["sts:AssumeRole", "sts:TagSession"]
        Resource = local.assume_statements.apply[each.key]
      }],
    )
  })
}

# Provider credentials of each repository: the containers only, their values are set by hand and never reach a state.
# The apply credentials are read only by the apply role; the plan role, which pull requests can assume, gets its own
# secret for read-only credentials.

resource "aws_secretsmanager_secret" "env" {
  for_each = { for repository, config in local.roles : repository => config if config.env_secret }

  name        = "terraform/${each.key}"
  description = "Provider credentials of the Terraform roots of ${each.key} (apply role only): JSON object of environment variables."
  tags        = var.tags
}

resource "aws_secretsmanager_secret" "plan_env" {
  for_each = { for repository, config in local.roles : repository => config if config.plan_env_secret }

  name        = "terraform/${each.key}/plan"
  description = "Read-only provider credentials of the Terraform roots of ${each.key} (plan role only): JSON object of environment variables."
  tags        = var.tags
}

resource "aws_iam_role_policy" "plan_env_secret" {
  for_each = aws_secretsmanager_secret.plan_env

  name = "terraform-env-secret"
  role = aws_iam_role.plan[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadEnvSecret"
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      Resource = each.value.arn
    }]
  })
}

resource "aws_iam_role_policy" "apply_env_secret" {
  for_each = aws_secretsmanager_secret.env

  name = "terraform-env-secret"
  role = aws_iam_role.apply[each.key].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "ReadEnvSecret"
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
      Resource = each.value.arn
    }]
  })
}

resource "aws_iam_role_policy_attachment" "plan" {
  for_each = local.plan_attachments

  role       = aws_iam_role.plan[each.value.repository].name
  policy_arn = each.value.arn
}

resource "aws_iam_role_policy_attachment" "apply" {
  for_each = local.apply_attachments

  role       = aws_iam_role.apply[each.value.repository].name
  policy_arn = each.value.arn
}
