output "function_arn" {
  description = "Rotation Lambda ARN, for aws_secretsmanager_secret_rotation.rotation_lambda_arn."
  value       = aws_lambda_function.rotator.arn
}

output "role_arn" {
  description = "IAM role of the rotation Lambda."
  value       = aws_iam_role.rotator.arn
}
