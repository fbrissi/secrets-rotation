terraform {
  required_version = ">= 1.11"

  required_providers {
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4"
    }
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.87"
    }
  }
}

locals {
  source = "${path.module}/../../src"

  minter_arns = var.minter_secret_arn == "" ? [] : [var.minter_secret_arn]
  admin_arns  = var.admin_secret_arn == "" ? [] : [var.admin_secret_arn]
  in_vpc      = length(var.subnet_ids) > 0

  rotator_statements = {
    random_value = [
      { actions = ["secretsmanager:GetRandomPassword"], resources = ["*"] },
    ]
    iam_access_key = [
      {
        actions   = ["iam:ListAccessKeys", "iam:CreateAccessKey", "iam:DeleteAccessKey"]
        resources = var.iam_user_arns
      },
    ]
    cloudflare_token = length(local.minter_arns) == 0 ? [] : [
      { actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"], resources = local.minter_arns },
    ]
    postgres_alternating_users = concat(
      [{ actions = ["secretsmanager:GetRandomPassword"], resources = ["*"] }],
      length(local.admin_arns) == 0 ? [] : [
        { actions = ["secretsmanager:GetSecretValue"], resources = local.admin_arns },
      ],
      length(var.user_secret_arns) == 0 ? [] : [
        { actions = ["secretsmanager:PutSecretValue"], resources = var.user_secret_arns },
      ],
    )
  }

  environment = merge(
    var.rotator == "random_value" ? {
      ROTATE_KEYS         = join(",", var.rotate_keys)
      VALUE_LENGTH        = tostring(var.value_length)
      EXCLUDE_PUNCTUATION = tostring(var.exclude_punctuation)
    } : {},
    var.rotator == "cloudflare_token" ? { MINTER_SECRET_ID = var.minter_secret_arn } : {},
    var.rotator == "postgres_alternating_users" ? {
      ADMIN_SECRET_ID       = var.admin_secret_arn
      USER_SUFFIXES         = join(",", var.user_suffixes)
      USER_SECRET_ID_FORMAT = var.user_secret_id_format
      SSL_MODE              = var.ssl_mode
      SSL_ROOT_CERT         = var.ssl_root_cert
      TEST_TIMEOUT_SECONDS  = tostring(var.test_timeout_seconds)
    } : {},
  )
}

data "aws_caller_identity" "current" {}

data "archive_file" "package" {
  type        = "zip"
  output_path = "${path.root}/.terraform/secrets-rotation/${var.name}.zip"
  source_dir  = local.source
  excludes    = ["**/__pycache__/**", "**/*.pyc", "*.egg-info/**"]
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rotator" {
  name                 = var.name
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  permissions_boundary = var.permissions_boundary_arn == "" ? null : var.permissions_boundary_arn
  tags                 = var.tags
}

data "aws_iam_policy_document" "rotator" {
  statement {
    sid = "RotateSecrets"
    actions = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:UpdateSecretVersionStage",
    ]
    resources = var.secret_arns
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.rotator.arn}:*"]
  }

  dynamic "statement" {
    for_each = length(var.kms_key_arns) == 0 ? [] : [1]

    content {
      sid       = "SecretKeys"
      actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
      resources = var.kms_key_arns
    }
  }

  # Lambda in a VPC: the service manages the function's network interfaces with the execution role. These EC2
  # actions do not support resource-level scoping for DescribeNetworkInterfaces, so they apply to "*".
  dynamic "statement" {
    for_each = local.in_vpc ? [1] : []

    content {
      sid = "VpcNetworkInterfaces"
      actions = [
        "ec2:CreateNetworkInterface",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DeleteNetworkInterface",
        "ec2:AssignPrivateIpAddresses",
        "ec2:UnassignPrivateIpAddresses",
      ]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = local.rotator_statements[var.rotator]

    content {
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_role_policy" "rotator" {
  name   = "rotate"
  role   = aws_iam_role.rotator.id
  policy = data.aws_iam_policy_document.rotator.json
}

resource "aws_cloudwatch_log_group" "rotator" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_arn == "" ? null : var.log_kms_key_arn
  tags              = var.tags
}

resource "aws_lambda_function" "rotator" {
  function_name    = var.name
  role             = aws_iam_role.rotator.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "secrets_rotation.composition.${var.rotator}.lambda_handler"
  filename         = data.archive_file.package.output_path
  source_code_hash = data.archive_file.package.output_base64sha256
  timeout          = var.timeout
  memory_size      = 256
  tags             = var.tags

  dynamic "vpc_config" {
    for_each = local.in_vpc ? [1] : []

    content {
      subnet_ids         = var.subnet_ids
      security_group_ids = var.security_group_ids
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.rotator.name
  }

  dynamic "environment" {
    for_each = length(local.environment) == 0 ? [] : [1]

    content {
      variables = local.environment
    }
  }

  depends_on = [aws_iam_role_policy.rotator]
}

# One permission per rotated secret: Secrets Manager may invoke the rotator only on behalf of those secrets.
resource "aws_lambda_permission" "secrets_manager" {
  for_each = { for index, arn in var.secret_arns : tostring(index) => arn }

  statement_id   = "SecretsManagerRotation${each.key}"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.rotator.function_name
  principal      = "secretsmanager.amazonaws.com"
  source_account = data.aws_caller_identity.current.account_id
  source_arn     = each.value
}
