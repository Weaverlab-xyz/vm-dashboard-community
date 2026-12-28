# `terraform test`: no credentials, no Graph calls. The providers are mocked.

mock_provider "azuread" {
  mock_data "azuread_domains" {
    defaults = { domains = [{ domain_name = "contoso.example", admin_managed = true, authentication_type = "Managed", default = true, initial = true, root = true, verified = true, supported_services = [] }] }
  }
  mock_data "azuread_service_principal" {
    defaults = {
      object_id    = "00000000-0000-0000-0000-000000000001"
      app_role_ids = { "RoleManagement.ReadWrite.Directory" = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8" }
    }
  }
  mock_data "azuread_user" {
    defaults = { object_id = "00000000-0000-0000-0000-000000000002" }
  }
  mock_resource "azuread_user" {
    defaults = { object_id = "00000000-0000-0000-0000-000000000003" }
  }
  mock_resource "azuread_directory_role" {
    defaults = { template_id = "00000000-0000-0000-0000-000000000004", object_id = "00000000-0000-0000-0000-000000000005" }
  }
  mock_resource "azuread_application" {
    defaults = { client_id = "00000000-0000-0000-0000-000000000006" }
  }
  mock_resource "azuread_service_principal" {
    defaults = { object_id = "00000000-0000-0000-0000-000000000007" }
  }
}

mock_provider "random" {}

# The break-glass user gets an id of its own, so including and excluding are told apart.
override_resource {
  target = azuread_user.break_glass
  values = { object_id = "00000000-0000-0000-0000-000000000099" }
}

variables {
  eligible_user_upn = "pat@contoso.example"
}

run "defaults" {
  command = apply

  assert {
    condition     = azuread_user.permanent.account_enabled == false && azuread_user.break_glass.account_enabled == false
    error_message = "Neither created user can sign in."
  }
  assert {
    condition     = azuread_user.break_glass.user_principal_name == "vmdv-break-glass@contoso.example"
    error_message = "The break-glass user's name marks it as one."
  }
  assert {
    condition     = azuread_conditional_access_policy.report_only.state == "enabledForReportingButNotEnforced" && azuread_conditional_access_policy.enforced.state == "enabled"
    error_message = "One report-only policy and one enforced."
  }
  assert {
    condition     = azuread_conditional_access_policy.enforced.conditions[0].users[0].excluded_users == tolist(["00000000-0000-0000-0000-000000000099"]) && azuread_conditional_access_policy.enforced.conditions[0].users[0].included_users == tolist([azuread_user.permanent.object_id])
    error_message = "The enforced policy excludes the break-glass user."
  }
  assert {
    condition     = azuread_app_role_assignment.self_grant[0].app_role_id == "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"
    error_message = "The app is granted RoleManagement.ReadWrite.Directory."
  }
}

run "no_app" {
  command = apply
  variables {
    include_self_grant_app = false
  }

  assert {
    condition     = output.expect["Apps that can grant themselves any role"] == []
    error_message = "include_self_grant_app = false: no app."
  }
}
