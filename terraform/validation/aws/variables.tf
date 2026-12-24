variable "prefix" {
  description = "Start of every name, and the vmdv-fixture tag's value. Lowercase letters, digits and hyphens."
  type        = string
  default     = "vmdv"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.prefix))
    error_message = "prefix is 2-21 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "aws_region" {
  description = "Region for the provider. IAM is global; this only satisfies the provider and the conditional Allow * test."
  type        = string
  default     = "us-east-1"
}

variable "other_account_id" {
  description = "Another account's 12-digit id, for the cross-account admin role. Empty leaves that role out."
  type        = string
  default     = ""
  validation {
    condition     = var.other_account_id == "" || can(regex("^[0-9]{12}$", var.other_account_id))
    error_message = "other_account_id is 12 digits, or empty."
  }
}
