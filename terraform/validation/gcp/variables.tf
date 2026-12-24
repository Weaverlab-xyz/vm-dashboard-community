variable "project_id" {
  description = "The test project: the one the dashboard reads (gcp_project_id)."
  type        = string
}

variable "test_user" {
  description = "A test person's email, made Owner. If the API refuses Owner for this person (it can, outside an organization), grant it in the console and import it."
  type        = string
}

variable "test_group" {
  description = "A test Google group's email: made Editor, given Token Creator on the admin service account, and eligible for the PAM entitlement."
  type        = string
}

variable "pam_approver" {
  description = "Who approves the PAM entitlement. Empty means test_user. Request it as a member of test_group who is someone other than the approver."
  type        = string
  default     = ""
}

variable "enable_pam" {
  description = "Enable the Privileged Access Manager API and create the entitlement."
  type        = bool
  default     = true
}

variable "sa_public_key_file" {
  description = "Path to an X.509 certificate (PEM) to upload as the admin service account's user-managed key. Empty: no key."
  type        = string
  default     = ""
}

variable "include_public_binding" {
  description = "Give allUsers Service Account User on the admin service account. Off by default: remove it straight after the check. An organization policy restricting domains will refuse it."
  type        = bool
  default     = false
}

variable "prefix" {
  description = "Start of every name. Lowercase letters, digits and hyphens; short, because service account ids are at most 30 characters."
  type        = string
  default     = "vmdv"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,11}$", var.prefix))
    error_message = "prefix is 2-12 lowercase letters, digits or hyphens, starting with a letter."
  }
}
