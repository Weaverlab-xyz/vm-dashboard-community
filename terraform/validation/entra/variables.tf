variable "eligible_user_upn" {
  description = "A test person who can sign in, made eligible for eligible_role through PIM. They activate it themselves in the Entra admin center."
  type        = string
}

variable "permanent_role" {
  description = "The directory role held permanently by the disabled test user and the break-glass user."
  type        = string
  default     = "Global Administrator"
}

variable "eligible_role" {
  description = "The directory role the eligible person may activate."
  type        = string
  default     = "Security Administrator"
}

variable "include_self_grant_app" {
  description = "Create the app registration with RoleManagement.ReadWrite.Directory. It has no credential; turn it off, or destroy, once checked."
  type        = bool
  default     = true
}

variable "prefix" {
  description = "Start of every name. Lowercase letters, digits and hyphens."
  type        = string
  default     = "vmdv"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.prefix))
    error_message = "prefix is 2-21 lowercase letters, digits or hyphens, starting with a letter."
  }
}
