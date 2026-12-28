# `terraform test`: no credentials, no Google calls. The provider is mocked.

mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = {
      name  = "projects/vmdv-test/serviceAccounts/fixture@vmdv-test.iam.gserviceaccount.com"
      email = "fixture@vmdv-test.iam.gserviceaccount.com"
    }
  }
  mock_resource "google_project_iam_custom_role" {
    defaults = { name = "projects/vmdv-test/roles/fixture" }
  }
}

variables {
  project_id = "vmdv-test"
  test_user  = "alex@example.test"
  test_group = "ops@example.test"
}

run "defaults" {
  command = apply

  assert {
    condition     = length(google_service_account_key.uploaded) == 0 && length(google_service_account_iam_member.public_user) == 0
    error_message = "No key and no allUsers binding unless asked for."
  }
  assert {
    condition     = google_privileged_access_manager_entitlement.project_iam_admin[0].approval_workflow[0].manual_approvals[0].steps[0].approvers[0].principals == toset(["user:alex@example.test"])
    error_message = "With no pam_approver, test_user approves."
  }
  assert {
    condition     = length(output.expect["Can grant themselves admin"]) == 4
    error_message = "Four service accounts that can grant themselves admin."
  }
  assert {
    condition     = google_project_iam_custom_role.act_as.permissions == toset(["iam.serviceAccounts.actAs", "run.services.create"])
    error_message = "The actAs custom role."
  }
}

run "options" {
  command = apply
  variables {
    enable_pam             = false
    include_public_binding = true
    pam_approver           = "sam@example.test"
    prefix                 = "t-1"
  }

  assert {
    condition     = length(google_privileged_access_manager_entitlement.project_iam_admin) == 0 && output.expect["Entitlements"] == []
    error_message = "enable_pam = false: no entitlement."
  }
  assert {
    condition     = google_service_account_iam_member.public_user[0].member == "allUsers"
    error_message = "include_public_binding adds allUsers."
  }
  assert {
    condition     = google_project_iam_custom_role.set_policy.role_id == "t_1_set_iam_policy"
    error_message = "Custom role ids may not hold hyphens."
  }
  assert {
    condition     = google_service_account.fixture["token_maker"].account_id == "t-1-token-maker"
    error_message = "Service account ids use hyphens."
  }
}

run "prefix_too_long" {
  command = plan
  variables {
    prefix = "much-too-long-a-prefix"
  }
  expect_failures = [var.prefix]
}
