# Test identities for the "Privileged access: GCP" steps of docs/preview/validation.md.
#
# Apply in a test project only: this makes a person Owner, a group Editor and a service
# account Owner, and lets others act as that account. The service accounts made here have
# no key unless you upload a public one (sa_public_key_file), so no private key is ever
# in Terraform state. `terraform destroy` removes the bindings, accounts and roles; the
# APIs it enabled stay enabled.
#
# Names start with <prefix>-. The `expect` output lists what the page should show.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source = "hashicorp/google"
      # google_privileged_access_manager_entitlement is in the GA provider from 6.x.
      version = ">= 6.0"
    }
  }
}

provider "google" {
  project = var.project_id
}

locals {
  sa       = "serviceAccount:${google_service_account.admin.email}"
  user     = "user:${var.test_user}"
  group    = "group:${var.test_group}"
  approver = var.pam_approver != "" ? var.pam_approver : var.test_user
  fixtures = { for k, v in google_service_account.fixture : k => "serviceAccount:${v.email}" }
  sa_purpose = {
    role_admin  = "Can grant themselves admin: Role Administrator"
    set_policy  = "Can grant themselves admin: custom role with setIamPolicy"
    act_as      = "Can grant themselves admin: custom role with actAs"
    token_maker = "Can grant themselves admin: Token Creator on the whole project"
  }
}

resource "google_project_service" "apis" {
  for_each           = toset(concat(["iam.googleapis.com"], var.enable_pam ? ["privilegedaccessmanager.googleapis.com"] : []))
  service            = each.value
  disable_on_destroy = false
}

# ── People and groups holding admin ──────────────────────────────────────────

resource "google_project_iam_member" "owner_user" {
  project = var.project_id
  role    = "roles/owner"
  member  = local.user
}

resource "google_project_iam_member" "editor_group" {
  project = var.project_id
  role    = "roles/editor"
  member  = local.group
}

# ── An admin service account, and who can act as it ─────────────────────────

resource "google_service_account" "admin" {
  account_id   = "${var.prefix}-admin"
  display_name = "vmdv: admin service account"
  description  = "Validation fixture: Owner on the project. No key unless one is uploaded."
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "admin_sa_owner" {
  project = var.project_id
  role    = "roles/owner"
  member  = local.sa
}

# A user-managed key from a public key you made: the private key never leaves your machine.
resource "google_service_account_key" "uploaded" {
  count              = var.sa_public_key_file == "" ? 0 : 1
  service_account_id = google_service_account.admin.name
  public_key_data    = filebase64(var.sa_public_key_file)
}

resource "google_service_account_iam_member" "group_token_creator" {
  service_account_id = google_service_account.admin.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = local.group
}

resource "google_service_account_iam_member" "public_user" {
  count              = var.include_public_binding ? 1 : 0
  service_account_id = google_service_account.admin.name
  role               = "roles/iam.serviceAccountUser"
  member             = "allUsers"
}

# ── Privileged Access Manager ────────────────────────────────────────────────

resource "google_privileged_access_manager_entitlement" "project_iam_admin" {
  count                = var.enable_pam ? 1 : 0
  entitlement_id       = "${var.prefix}-project-iam-admin"
  location             = "global"
  parent               = "projects/${var.project_id}"
  max_request_duration = "3600s"
  eligible_users {
    principals = [local.group]
  }
  privileged_access {
    gcp_iam_access {
      resource_type = "cloudresourcemanager.googleapis.com/Project"
      resource      = "//cloudresourcemanager.googleapis.com/projects/${var.project_id}"
      role_bindings {
        role = "roles/resourcemanager.projectIamAdmin"
      }
    }
  }
  requester_justification_config {
    unstructured {}
  }
  approval_workflow {
    manual_approvals {
      steps {
        approvals_needed = 1
        approvers {
          principals = ["user:${local.approver}"]
        }
      }
    }
  }
  depends_on = [google_project_service.apis]
}

# ── Can grant themselves admin ───────────────────────────────────────────────
# Service accounts with no key, so the test needs no other person or group: a principal
# already privileged on the project is never listed here.

resource "google_service_account" "fixture" {
  for_each     = local.sa_purpose
  account_id   = "${var.prefix}-${replace(each.key, "_", "-")}"
  display_name = "vmdv: ${each.value}"
  description  = "Validation fixture. No key."
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_custom_role" "set_policy" {
  role_id     = "${replace(var.prefix, "-", "_")}_set_iam_policy"
  title       = "vmdv: set the project IAM policy"
  permissions = ["resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy"]
}

resource "google_project_iam_custom_role" "act_as" {
  role_id     = "${replace(var.prefix, "-", "_")}_act_as"
  title       = "vmdv: deploy Cloud Run as any service account"
  permissions = ["iam.serviceAccounts.actAs", "run.services.create"]
}

resource "google_project_iam_member" "self_grant" {
  for_each = {
    role_admin  = "roles/iam.roleAdmin"
    set_policy  = google_project_iam_custom_role.set_policy.name
    act_as      = google_project_iam_custom_role.act_as.name
    token_maker = "roles/iam.serviceAccountTokenCreator"
  }
  project = var.project_id
  role    = each.value
  member  = local.fixtures[each.key]
}
