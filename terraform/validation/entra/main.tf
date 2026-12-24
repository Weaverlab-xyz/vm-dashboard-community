# Test objects for the "Privileged access: Entra ID" steps of docs/preview/validation.md.
#
# Apply in a test tenant only. It creates:
#   - a disabled user with a permanent privileged role (Global Administrator by default);
#   - a disabled break-glass user, named as one;
#   - an eligible (PIM) assignment for a person you name, who activates it themselves;
#   - one report-only Conditional Access policy, and one enforced policy that excludes the
#     break-glass user. Both apply only to the users made here, so nobody else is affected;
#   - an app registration with RoleManagement.ReadWrite.Directory, admin-consented, and no
#     credential, so nothing can sign in as it.
#
# The two users are disabled and their passwords are random and never output, so neither
# can sign in. The eligible assignment and Conditional Access need Entra ID P2 (or a
# trial). `terraform destroy` removes all of it.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = ">= 3.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.0"
    }
  }
}

provider "azuread" {}

data "azuread_domains" "default" {
  only_default = true
}

data "azuread_user" "eligible" {
  user_principal_name = var.eligible_user_upn
}

locals {
  domain = data.azuread_domains.default.domains[0].domain_name
  # Microsoft Graph's app id, the same in every tenant.
  graph_app_id = "00000003-0000-0000-c000-000000000000"
}

resource "random_password" "user" {
  for_each = toset(["permanent", "break_glass"])
  length   = 32
  special  = true
}

# ── A permanent privileged role ──────────────────────────────────────────────

resource "azuread_user" "permanent" {
  user_principal_name = "${var.prefix}-permanent-admin@${local.domain}"
  display_name        = "vmdv permanent admin"
  password            = random_password.user["permanent"].result
  account_enabled     = false
}

resource "azuread_directory_role" "permanent" {
  display_name = var.permanent_role
}

resource "azuread_directory_role_assignment" "permanent" {
  role_id             = azuread_directory_role.permanent.template_id
  principal_object_id = azuread_user.permanent.object_id
}

# ── Break-glass ──────────────────────────────────────────────────────────────
# The dashboard knows a break-glass account by its name, which must contain "break-glass"
# (or "emergency access"). It holds the same role permanently: that is not counted, and the
# exclusion from the enforced policy below is listed.

resource "azuread_user" "break_glass" {
  user_principal_name = "${var.prefix}-break-glass@${local.domain}"
  display_name        = "vmdv break-glass"
  password            = random_password.user["break_glass"].result
  account_enabled     = false
}

resource "azuread_directory_role_assignment" "break_glass" {
  role_id             = azuread_directory_role.permanent.template_id
  principal_object_id = azuread_user.break_glass.object_id
}

# ── Eligible through PIM ─────────────────────────────────────────────────────

resource "azuread_directory_role" "eligible" {
  display_name = var.eligible_role
}

resource "azuread_directory_role_eligibility_schedule_request" "eligible" {
  role_definition_id = azuread_directory_role.eligible.template_id
  principal_id       = data.azuread_user.eligible.object_id
  directory_scope_id = "/"
  justification      = "vm-dashboard preview validation"
}

# ── Conditional Access ───────────────────────────────────────────────────────

resource "azuread_conditional_access_policy" "report_only" {
  display_name = "${var.prefix} report-only"
  state        = "enabledForReportingButNotEnforced"
  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = [azuread_user.permanent.object_id]
    }
  }
  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}

resource "azuread_conditional_access_policy" "enforced" {
  display_name = "${var.prefix} enforced, break-glass excluded"
  state        = "enabled"
  conditions {
    client_app_types = ["all"]
    applications {
      included_applications = ["All"]
    }
    users {
      included_users = [azuread_user.permanent.object_id]
      excluded_users = [azuread_user.break_glass.object_id]
    }
  }
  grant_controls {
    operator          = "OR"
    built_in_controls = ["mfa"]
  }
}

# ── An app that can grant itself any role ────────────────────────────────────

data "azuread_service_principal" "graph" {
  client_id = local.graph_app_id
}

resource "azuread_application" "self_grant" {
  count        = var.include_self_grant_app ? 1 : 0
  display_name = "${var.prefix} self-grant app (delete after validation)"
  notes        = "vm-dashboard validation fixture. No credential."
}

resource "azuread_service_principal" "self_grant" {
  count     = var.include_self_grant_app ? 1 : 0
  client_id = azuread_application.self_grant[0].client_id
}

# Admin consent for an application permission is this assignment.
resource "azuread_app_role_assignment" "self_grant" {
  count               = var.include_self_grant_app ? 1 : 0
  app_role_id         = data.azuread_service_principal.graph.app_role_ids["RoleManagement.ReadWrite.Directory"]
  principal_object_id = azuread_service_principal.self_grant[0].object_id
  resource_object_id  = data.azuread_service_principal.graph.object_id
}
