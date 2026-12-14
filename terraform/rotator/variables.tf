variable "name" {
  description = "Lambda function and IAM role name."
  type        = string
}

variable "rotator" {
  description = "Rotator to deploy: random_value, iam_access_key, or cloudflare_token."
  type        = string

  validation {
    condition     = contains(["random_value", "iam_access_key", "cloudflare_token"], var.rotator)
    error_message = "rotator must be random_value, iam_access_key, or cloudflare_token."
  }
}

variable "secret_arns" {
  description = "ARNs of the secrets this Lambda rotates."
  type        = list(string)

  validation {
    condition     = length(var.secret_arns) > 0
    error_message = "secret_arns must list at least one secret."
  }
}

variable "kms_key_arns" {
  description = "Customer managed KMS keys of those secrets; empty when they use the AWS managed key."
  type        = list(string)
  default     = []
}

variable "rotate_keys" {
  description = "random_value: JSON keys regenerated on each rotation."
  type        = list(string)
  default     = []
}

variable "value_length" {
  description = "random_value: length of generated values."
  type        = number
  default     = 48
}

variable "exclude_punctuation" {
  description = "random_value: generate letters and digits only."
  type        = bool
  default     = true
}

variable "iam_user_arns" {
  description = "iam_access_key: ARNs of the IAM users whose keys are rotated."
  type        = list(string)
  default     = []
}

variable "minter_secret_arn" {
  description = "cloudflare_token: ARN of the secret holding the minter token; empty for a secret in roll mode."
  type        = string
  default     = ""
}

variable "log_retention_days" {
  description = "CloudWatch log retention."
  type        = number
  default     = 90
}

variable "log_kms_key_arn" {
  description = "KMS key of the log group; empty for the default encryption."
  type        = string
  default     = ""
}

variable "permissions_boundary_arn" {
  description = "Permissions boundary of the Lambda role; empty for none."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Tags of the created resources."
  type        = map(string)
  default     = {}
}
