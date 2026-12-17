variable "name" {
  description = "Lambda function and IAM role name."
  type        = string
}

variable "rotator" {
  description = "Rotator to deploy: random_value, iam_access_key, cloudflare_token, or postgres_alternating_users."
  type        = string

  validation {
    condition     = contains(["random_value", "iam_access_key", "cloudflare_token", "postgres_alternating_users"], var.rotator)
    error_message = "rotator must be random_value, iam_access_key, cloudflare_token, or postgres_alternating_users."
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

variable "admin_secret_arn" {
  description = "postgres_alternating_users: ARN of the secret of the role that sets the passwords (CREATEROLE, ADMIN OPTION on the login roles)."
  type        = string
  default     = ""

  validation {
    condition     = var.rotator != "postgres_alternating_users" || var.admin_secret_arn != ""
    error_message = "postgres_alternating_users needs admin_secret_arn."
  }
}

variable "user_secret_arns" {
  description = "postgres_alternating_users: per-user secrets the Lambda writes in setSecret (for example the RDS Proxy secret of each login role)."
  type        = list(string)
  default     = []
}

variable "user_suffixes" {
  description = "postgres_alternating_users: the two login role suffixes the username alternates between."
  type        = list(string)
  default     = ["_a", "_b"]

  validation {
    condition     = length(var.user_suffixes) == 2
    error_message = "user_suffixes must list exactly two suffixes."
  }
}

variable "user_secret_id_format" {
  description = "postgres_alternating_users: per-user secret id, with {secret_id} and {suffix} (suffix without its leading _ or -), for example \"{secret_id}/proxy-{suffix}\"; empty for none."
  type        = string
  default     = ""
}

variable "ssl_mode" {
  description = "postgres_alternating_users: verify-full (chain and host name) or require (encrypted, server not verified)."
  type        = string
  default     = "verify-full"

  validation {
    condition     = contains(["verify-full", "require"], var.ssl_mode)
    error_message = "ssl_mode must be verify-full or require."
  }
}

variable "ssl_root_cert" {
  description = "postgres_alternating_users: CA bundle path in the Lambda for verify-full (for example from a layer); empty for the system store."
  type        = string
  default     = ""
}

variable "test_timeout_seconds" {
  description = "postgres_alternating_users: how long testSecret retries the login through the secret's host (RDS Proxy picks up secret changes with a delay). Keep it below timeout."
  type        = number
  default     = 60
}

variable "timeout" {
  description = "Lambda timeout in seconds."
  type        = number
  default     = 120
}

variable "subnet_ids" {
  description = "Subnets of the Lambda when it must reach a private endpoint (for example a database); empty for no VPC. The subnets need a route to Secrets Manager (NAT or an interface endpoint)."
  type        = list(string)
  default     = []
}

variable "security_group_ids" {
  description = "Security groups of the Lambda in the VPC (with subnet_ids)."
  type        = list(string)
  default     = []

  validation {
    condition     = length(var.subnet_ids) == 0 || length(var.security_group_ids) > 0
    error_message = "security_group_ids must not be empty when subnet_ids is set."
  }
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
