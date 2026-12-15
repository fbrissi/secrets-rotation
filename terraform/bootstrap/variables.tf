variable "name" {
  description = "Prefix of the KMS alias and IAM role names, e.g. acme-terraform."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{0,30}$", var.name))
    error_message = "name must be up to 31 letters, digits, or hyphens."
  }
}

variable "state_bucket_name" {
  description = "S3 bucket of the Terraform state and saved plans. Created here when create_state_backend is true."
  type        = string
}

variable "create_state_backend" {
  description = "Create the state bucket and KMS key in this account. False in accounts that only hold roles and use a backend of another account."
  type        = bool
  default     = true
}

variable "state_kms_key_arn" {
  description = "KMS key of a backend created in another account (create_state_backend = false)."
  type        = string
  default     = ""
}

variable "create_github_oidc_provider" {
  description = "Create the GitHub Actions OIDC provider. False when the account already has one: set github_oidc_provider_arn."
  type        = bool
  default     = true
}

variable "github_oidc_provider_arn" {
  description = "Existing GitHub Actions OIDC provider (create_github_oidc_provider = false)."
  type        = string
  default     = ""
}

variable "repositories" {
  description = <<-EOT
    GitHub repositories ("owner/name") whose Terraform roots run in this account. Each gets a plan role (pull
    requests and comments on the default branch) and an apply role (only the environments <environment_prefix><root>).
    plan_policy_arns and apply_policy_arns are attached to the roles; *_assume_role_arns are roles of other accounts
    the providers assume. owner_id and repository_id (GitHub numeric ids) also trust the immutable subjects
    "repo:<owner>@<owner_id>/<name>@<repository_id>:...", which repositories created after GitHub enabled them send.
    env_secret creates an empty Secrets Manager secret "terraform/<owner>/<name>" (value set by hand) that only the
    apply role reads: a JSON object of environment variables for the providers, e.g.
    {"TF_VAR_cloudflare_api_token": "..."}. plan_env_secret creates a second one, "terraform/<owner>/<name>/plan",
    that only the plan role reads, for read-only provider credentials: the plan role trusts pull requests, so it must
    never reach the apply credentials. plan_policy_arns is empty by default; attach only what the plan must read.
  EOT
  type = map(object({
    roots                  = list(string)
    owner_id               = optional(string, "")
    repository_id          = optional(string, "")
    env_secret             = optional(bool, false)
    plan_env_secret        = optional(bool, false)
    default_branch         = optional(string, "main")
    plan_policy_arns       = optional(list(string), [])
    apply_policy_arns      = optional(list(string), [])
    plan_assume_role_arns  = optional(list(string), [])
    apply_assume_role_arns = optional(list(string), [])
  }))
  default = {}

  validation {
    condition = alltrue([
      for repository, config in var.repositories :
      can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repository)) && length(config.roots) > 0
    ])
    error_message = "repositories keys must be owner/name and list at least one root."
  }
}

variable "external_principals" {
  description = "Roles of other accounts allowed on one repository's state and plans in this backend, keyed by any label: { repository = \"owner/name\", role_arns = [...] }."
  type = map(object({
    repository = string
    role_arns  = list(string)
  }))
  default = {}
}

variable "environment_prefix" {
  description = "Prefix of the GitHub environments the apply roles trust; must match the workflow input of the same name."
  type        = string
  default     = "terraform-"
}

variable "plan_retention_days" {
  description = "Days a saved plan is kept before it expires."
  type        = number
  default     = 14
}

variable "noncurrent_version_retention_days" {
  description = "Days previous state versions are kept."
  type        = number
  default     = 180
}

variable "max_session_duration" {
  description = "Maximum session of the plan and apply roles, in seconds."
  type        = number
  default     = 3600
}

variable "tags" {
  description = "Tags."
  type        = map(string)
  default     = {}
}
