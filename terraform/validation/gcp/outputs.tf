output "expect" {
  description = "What the GCP section of the Privileged access page should show, by checklist step."
  value = {
    "Standing admin (people and groups)" = [local.user, local.group]
    "Admin service account" = [
      "${local.sa}: can be acted as by ${local.group}${var.include_public_binding ? " and allUsers" : ""}; ${var.sa_public_key_file == "" ? "no" : "1"} downloaded key"
    ]
    "Entitlements" = [for e in google_privileged_access_manager_entitlement.project_iam_admin :
    "${e.entitlement_id}: Project IAM Admin, requested by ${local.group}, at most 1 hour, approval required"]
    "Can grant themselves admin" = [for k, v in local.sa_purpose : "${local.fixtures[k]} (${v})"]
  }
}
