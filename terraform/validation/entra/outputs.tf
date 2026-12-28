output "expect" {
  description = "What the Entra section of the Privileged access page should show, by checklist step."
  value = {
    "Privileged roles held permanently" = ["${azuread_user.permanent.user_principal_name}: ${var.permanent_role}"]
    "Not counted as permanent"          = ["${azuread_user.break_glass.user_principal_name} (break-glass)", "${var.eligible_user_upn}: ${var.eligible_role}, once activated"]
    "Break-glass excluded from"         = [azuread_conditional_access_policy.enforced.display_name]
    "Report-only policies"              = [azuread_conditional_access_policy.report_only.display_name]
    "Apps that can grant themselves any role" = [for a in azuread_application.self_grant :
    "${a.display_name}: RoleManagement.ReadWrite.Directory"]
  }
}
