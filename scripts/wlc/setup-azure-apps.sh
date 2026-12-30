#!/usr/bin/env bash
# Workload Credentials — the Azure app-registration prerequisites.
#
# `terraform/workload_credentials` deliberately does not create these. The integration
# app's client secret is the root of the whole Azure path, and creating it in Terraform
# would write it into state. So it happens here with the az CLI, and the script hands you
# the four values the module needs.
#
# What it creates
# ---------------
#   1. An **integration** app registration + service principal + client secret. Workload
#      Credentials authenticates as this.
#   2. A **target** app registration + service principal. Credentials are minted *onto*
#      this, and it is what the dashboard effectively acts as.
#   3. Ownership: the integration SP becomes an owner of the target app, **and** gets the
#      Graph application permission Application.ReadWrite.OwnedBy with admin consent.
#      It takes both: ownership says which app, the permission lets an app-only caller
#      add and remove passwords at all. OwnedBy reaches only the apps it owns, unlike
#      Application.ReadWrite.All, which reaches every app in the directory. The Portal
#      cannot set the ownership: its owners picker accepts users, not service principals.
#      Consent needs Global Administrator or Privileged Role Administrator; without it
#      the script carries on and prints what to ask an administrator to run.
#   4. The target SP's Azure RBAC, **copied from a reference service principal** rather
#      than hardcoded.
#   5. Optionally (--everyday-sp), the same copy onto the app the dashboard's SPIFFE
#      identity is federated to, **minus every role that can write role assignments**
#      (Owner, User Access Administrator, Role Based Access Control Administrator, and any
#      custom role whose actions reach Microsoft.Authorization/roleAssignments/write).
#      That is the wlc_azure_everyday_source = federation split: pages and API calls run
#      as the federated app, and the Workload Credentials password, which keeps the
#      role-assignment rights, is minted only inside jobs. No second target app needed.
#
# Why the RBAC is copied rather than listed
# -----------------------------------------
# The target app needs whatever the dashboard actually uses: Contributor on the resource
# group, Storage Blob Data Contributor on the storage account (a data-plane role that
# Contributor does NOT include), Key Vault secret access, and — depending on which
# features are enabled — subscription-scoped Reader, Cost Management Reader, AcrPull and
# User Access Administrator on the resource group.
#
# Writing that list here would make it a second definition of grants that
# `scripts/sandbox/Linux/setup-azure.sh` already applies, and the two would drift the
# first time either changed. That is the failure this repository hits most often.
#
# So point --reference-sp at the service principal the dashboard uses today and every
# role assignment it holds is replicated onto the target. Parity by construction, and it
# answers "what does the target need?" with "exactly what your working one has."
#
# Worth stating plainly because an earlier version of the module's own comments had it
# wrong: the grants do NOT come with it if you point setup-azure.sh at the target app.
# That script creates and grants its *own* service principal, so a separate app
# registration starts with nothing and every call 403s.
#
# Idempotent: re-running reuses existing apps and skips assignments already present.
# There is no PowerShell twin yet — on Windows, run this from WSL, which is where `az`
# lives for this repository anyway.
set -Eeuo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../sandbox/Linux/lib/common.sh
source "$_HERE/../sandbox/Linux/lib/common.sh"

PREFIX="vm-dashboard-wlc"
REFERENCE_SP=""
EVERYDAY_SP=""
KEY_VAULT=""
SECRET_YEARS="1"
DRY_RUN=0
COPY_RBAC=1
STATE_DIR="${WLC_STATE_DIR:-$HOME/.dashboard-wlc}"

usage() {
  cat >&2 <<'USAGE'
Usage: setup-azure-apps.sh --reference-sp <appId|objectId> [options]

  --reference-sp ID   The service principal whose role assignments to copy onto the
                      target app. Use the one the dashboard authenticates with today
                      (azure_client_id in its settings). Required unless --no-rbac.
  --prefix NAME       Name prefix for the two app registrations.
                      Default: vm-dashboard-wlc
  --everyday-sp ID    The app the dashboard's SPIFFE identity is federated to (its
                      azure_client_id with wlc_azure_everyday_source = federation).
                      Gets the reference SP's roles minus any that can write role
                      assignments. Its federated credential is not created here.
  --key-vault NAME    Also copy the reference SP's Key Vault secret permissions to the
                      target. Only needed for access-policy vaults; RBAC vaults are
                      already covered by the role-assignment copy.
  --secret-years N    Lifetime of the integration app's client secret. Default: 1
  --no-rbac           Create the apps, ownership and Graph permission only. Grant the
                      target its Azure roles yourself.
  --dry-run           Print what would happen and change nothing.
  -h, --help          This message.
USAGE
  exit "${1:-1}"
}

while (( $# )); do
  case "$1" in
    --reference-sp) REFERENCE_SP="${2:?}"; shift 2 ;;
    --everyday-sp)  EVERYDAY_SP="${2:?}";  shift 2 ;;
    --prefix)       PREFIX="${2:?}";       shift 2 ;;
    --key-vault)    KEY_VAULT="${2:?}";    shift 2 ;;
    --secret-years) SECRET_YEARS="${2:?}"; shift 2 ;;
    --no-rbac)      COPY_RBAC=0;           shift ;;
    --dry-run)      DRY_RUN=1;             shift ;;
    -h|--help)      usage 0 ;;
    *) err "unknown argument: $1"; usage ;;
  esac
done

# ── Preflight ─────────────────────────────────────────────────────────────────

command -v az >/dev/null || die "az CLI not found. This is the one hard dependency."
command -v jq >/dev/null || die "jq not found (apt install jq)."

ACCOUNT_JSON="$(az account show -o json 2>/dev/null)" \
  || die "not signed in. Run: az login"
SUBSCRIPTION_ID="$(jq -r '.id' <<<"$ACCOUNT_JSON")"
TENANT_ID="$(jq -r '.tenantId' <<<"$ACCOUNT_JSON")"
ok "Subscription $SUBSCRIPTION_ID in tenant $TENANT_ID"

(( COPY_RBAC )) && [[ -z "$REFERENCE_SP" ]] && {
  err "--reference-sp is required unless you pass --no-rbac."
  err "It is the service principal the dashboard uses today — its azure_client_id."
  exit 1
}

INTEGRATION_APP_NAME="${PREFIX}-integration"
TARGET_APP_NAME="${PREFIX}-target"

# ── App registrations ─────────────────────────────────────────────────────────
#
# `az ad app create` returns both ids and they are easy to confuse: `.appId` is the
# Application (client) ID, `.id` is the **Object ID**. Workload Credentials wants the
# Object ID for the target app, and the provider calls that out explicitly because it is
# the most common mistake in Azure setup — the resulting failure does not name the field.

app_object_id() {
  az ad app list --display-name "$1" --query "[0].id" -o tsv 2>/dev/null | head -1
}

ensure_app() {
  local name="$1" existing
  existing="$(app_object_id "$name")"
  if [[ -n "$existing" && "$existing" != "None" ]]; then
    ok "Reusing app registration $name ($existing)" >&2
    printf '%s' "$existing"
    return 0
  fi
  if (( DRY_RUN )); then
    info "would create app registration $name" >&2
    printf '%s' "00000000-0000-0000-0000-000000000000"
    return 0
  fi
  az ad app create --display-name "$name" --query id -o tsv
}

INTEGRATION_OBJECT_ID="$(ensure_app "$INTEGRATION_APP_NAME")"
TARGET_OBJECT_ID="$(ensure_app "$TARGET_APP_NAME")"
ok "Integration app object id: $INTEGRATION_OBJECT_ID"
ok "Target app object id:      $TARGET_OBJECT_ID"

app_client_id() {
  az ad app show --id "$1" --query appId -o tsv 2>/dev/null
}

if (( DRY_RUN )); then
  INTEGRATION_CLIENT_ID="<integration-client-id>"
else
  INTEGRATION_CLIENT_ID="$(app_client_id "$INTEGRATION_OBJECT_ID")"
fi

# ── Service principals ────────────────────────────────────────────────────────
#
# An app registration is not a principal. Both need an SP: the integration's to be made
# an owner, the target's to hold role assignments.
#
# A freshly created SP lags in Entra — `az ad sp show` 404s until it replicates — so
# every lookup is retried. `az ad sp list` would instead return an empty string with exit
# 0, which no retry could catch.

ensure_sp() {
  local app_client_id="$1" existing
  existing="$(az ad sp show --id "$app_client_id" --query id -o tsv 2>/dev/null || true)"
  if [[ -n "$existing" && "$existing" != "None" ]]; then
    printf '%s' "$existing"
    return 0
  fi
  if (( DRY_RUN )); then
    printf '%s' "00000000-0000-0000-0000-000000000000"
    return 0
  fi
  az ad sp create --id "$app_client_id" >/dev/null 2>&1 || true
  retry 8 5 az ad sp show --id "$app_client_id" --query id -o tsv
}

if (( DRY_RUN )); then
  INTEGRATION_SP_OBJECT_ID="<integration-sp-object-id>"
  TARGET_SP_OBJECT_ID="<target-sp-object-id>"
  info "would create service principals for both apps"
else
  TARGET_CLIENT_ID="$(app_client_id "$TARGET_OBJECT_ID")"
  INTEGRATION_SP_OBJECT_ID="$(ensure_sp "$INTEGRATION_CLIENT_ID")"
  TARGET_SP_OBJECT_ID="$(ensure_sp "$TARGET_CLIENT_ID")"
  ok "Integration SP object id: $INTEGRATION_SP_OBJECT_ID"
  ok "Target SP object id:      $TARGET_SP_OBJECT_ID"
fi

# ── Ownership ─────────────────────────────────────────────────────────────────
#
# Which app the integration may manage. On its own this is not enough; see the Graph
# permission below.

if (( DRY_RUN )); then
  info "would add the integration SP as an owner of $TARGET_APP_NAME"
elif az ad app owner list --id "$TARGET_OBJECT_ID" --query "[].id" -o tsv 2>/dev/null \
     | grep -qx "$INTEGRATION_SP_OBJECT_ID"; then
  ok "Integration SP already owns the target app"
else
  retry 6 5 az ad app owner add --id "$TARGET_OBJECT_ID" \
    --owner-object-id "$INTEGRATION_SP_OBJECT_ID"
  ok "Integration SP is now an owner of the target app"
fi

# ── The Graph permission ──────────────────────────────────────────────────────
#
# Workload Credentials signs in as the integration app with no user, and Graph refuses
# addPassword to such a caller without an application permission, owner or not. The
# failure is azure_permission_denied at the first mint. OwnedBy is the narrowest one.

GRAPH_APP_ID="00000003-0000-0000-c000-000000000000"
OWNED_BY_ROLE_ID="18a4783c-866b-4cc7-a460-3d5e5662c884"   # Application.ReadWrite.OwnedBy
CONSENT_PENDING=0

owned_by_granted() {
  az rest --method GET \
    --url "https://graph.microsoft.com/v1.0/servicePrincipals/$INTEGRATION_SP_OBJECT_ID/appRoleAssignments" \
    --query "value[?appRoleId=='$OWNED_BY_ROLE_ID'] | length(@)" -o tsv 2>/dev/null \
    | grep -qx "1"
}

if (( DRY_RUN )); then
  info "would request Application.ReadWrite.OwnedBy for the integration app and grant admin consent"
elif owned_by_granted; then
  ok "Integration app already holds Application.ReadWrite.OwnedBy"
else
  az ad app permission add --id "$INTEGRATION_CLIENT_ID" --api "$GRAPH_APP_ID" \
    --api-permissions "$OWNED_BY_ROLE_ID=Role" >/dev/null 2>&1 \
    || warn "could not request Application.ReadWrite.OwnedBy on the integration app"
  # Retried for replication: consent can 404 on a permission added seconds ago.
  if retry 3 10 az ad app permission admin-consent --id "$INTEGRATION_CLIENT_ID"; then
    ok "Admin consent granted for Application.ReadWrite.OwnedBy"
  else
    CONSENT_PENDING=1
    warn "Admin consent was NOT granted. Minting will fail until an administrator"
    warn "(Global Administrator or Privileged Role Administrator) runs:"
    warn "    az ad app permission admin-consent --id $INTEGRATION_CLIENT_ID"
  fi
fi

# ── The client secret ─────────────────────────────────────────────────────────
#
# Written to a 0600 file rather than stdout: it belongs in TF_VAR_… or the dashboard's
# config, not in a terminal scrollback or a CI log. Same treatment setup-azure.sh gives
# the sandbox SP's credentials.

SECRET_FILE="$STATE_DIR/azure-integration.json"
if (( DRY_RUN )); then
  info "would reset the integration app's client secret into $SECRET_FILE"
elif [[ -s "$SECRET_FILE" ]] && jq -e '.password' "$SECRET_FILE" >/dev/null 2>&1; then
  ok "Reusing the integration client secret at $SECRET_FILE"
else
  mkdir -p "$STATE_DIR"
  # `credential reset` rather than `credential add`: a re-run should leave exactly one
  # usable secret rather than accumulating them, and the app registration caps how many
  # it will hold.
  az ad app credential reset --id "$INTEGRATION_CLIENT_ID" \
    --display-name "workload-credentials" --years "$SECRET_YEARS" -o json > "$SECRET_FILE"
  chmod 600 "$SECRET_FILE"
  ok "Integration client secret written to $SECRET_FILE (mode 600)"
fi

# ── Copy the reference SP's role assignments ───────────────────────────────────

# Whether a role can write role assignments, i.e. hand out more access than it holds.
# Built-ins by name; anything else by its definition's actions minus notActions, so a
# custom role is judged on what it grants, not on what it is called.
grants_rbac_write() {
  local role_id="$1" role_name="$2"
  case "$role_name" in
    "Owner"|"User Access Administrator"|"Role Based Access Control Administrator")
      return 0 ;;
  esac
  az role definition list --name "${role_id##*/}" -o json 2>/dev/null | jq -e '
    [.[0].permissions[]? |
      ((.actions // []) | map(test("^(\\*|Microsoft\\.Authorization/(\\*|\\*/write|roleAssignments/(\\*|write)))$"; "i")) | any) and
      ((.notActions // []) | map(test("^Microsoft\\.Authorization/(\\*|\\*/write|roleAssignments/(\\*|write))$"; "i")) | any | not)
    ] | any' >/dev/null
}

# copy_roles <assignee object id> <label> <skip role-assignment writers: 0|1>
copy_roles() {
  local assignee="$1" label="$2" skip_writers="$3"
  # roleDefinitionId rather than roleDefinitionName: a custom role's name is not
  # guaranteed to resolve, and this deployment uses at least one ("Dashboard Image
  # Promoter" for an external image gallery).
  while IFS=$'\t' read -r role_id role_name scope; do
    [[ -z "$role_id" ]] && continue
    if (( skip_writers )) && grants_rbac_write "$role_id" "$role_name"; then
      info "$label: NOT granting '$role_name' at $scope (it can write role assignments)"
      continue
    fi
    if (( DRY_RUN )); then
      info "$label: would grant '$role_name' at $scope"
      continue
    fi
    if az role assignment list --assignee "$assignee" \
         --scope "$scope" --query "[?roleDefinitionId=='$role_id'] | length(@)" \
         -o tsv 2>/dev/null | grep -qx "1"; then
      ok "$label: already granted: $role_name at $scope"
      continue
    fi
    # PrincipalNotFound here is Entra replication, not a permissions problem.
    if retry 8 5 az role assignment create \
        --assignee-object-id "$assignee" \
        --assignee-principal-type ServicePrincipal \
        --role "$role_id" --scope "$scope" >/dev/null; then
      ok "$label: granted: $role_name at $scope"
    else
      warn "$label: could NOT grant '$role_name' at $scope"
      warn "  Creating an assignment needs Microsoft.Authorization/roleAssignments/write"
      warn "  at that scope — Owner or User Access Administrator. Grant it by hand:"
      warn "    az role assignment create --assignee-object-id $assignee \\"
      warn "      --assignee-principal-type ServicePrincipal \\"
      warn "      --role '$role_name' --scope '$scope'"
    fi
  done < <(jq -r '.[] | [.roleDefinitionId, .roleDefinitionName, .scope] | @tsv' \
             <<<"$ASSIGNMENTS")
}


if (( ! COPY_RBAC )); then
  warn "Skipping the RBAC copy (--no-rbac). The target app has NO permissions yet;"
  warn "grant it before enabling the Azure dynamic tier or every call will 403."
else
  REF_OBJECT_ID="$(retry 6 5 az ad sp show --id "$REFERENCE_SP" --query id -o tsv)" \
    || die "could not resolve --reference-sp '$REFERENCE_SP' to a service principal"
  info "Copying role assignments from reference SP $REF_OBJECT_ID"

  ASSIGNMENTS="$(az role assignment list --assignee "$REF_OBJECT_ID" --all -o json)"
  COUNT="$(jq 'length' <<<"$ASSIGNMENTS")"
  (( COUNT )) || warn "the reference SP holds NO role assignments — is it the right one?"

  copy_roles "$TARGET_SP_OBJECT_ID" "target" 0

  if [[ -n "$EVERYDAY_SP" ]]; then
    EVERYDAY_OBJECT_ID="$(retry 6 5 az ad sp show --id "$EVERYDAY_SP" --query id -o tsv)" \
      || die "could not resolve --everyday-sp '$EVERYDAY_SP' to a service principal"
    info "Copying the same roles onto the everyday app $EVERYDAY_OBJECT_ID," \
         "without role-assignment rights"
    copy_roles "$EVERYDAY_OBJECT_ID" "everyday" 1
  fi
fi

# ── Key Vault access policy ───────────────────────────────────────────────────
#
# Only for access-policy vaults. An RBAC vault's permissions are role assignments and
# were already handled above — which is the distinction that catches people out, since
# Contributor grants neither.

if [[ -n "$KEY_VAULT" ]]; then
  if (( DRY_RUN )); then
    info "would grant the target SP get/list/set/delete on Key Vault $KEY_VAULT"
  else
    KV_RBAC="$(az keyvault show -n "$KEY_VAULT" \
      --query "properties.enableRbacAuthorization" -o tsv 2>/dev/null || echo "unknown")"
    if [[ "$KV_RBAC" == "true" ]]; then
      ok "Key Vault $KEY_VAULT is RBAC-mode; its access came with the role copy above"
    else
      for kv_oid in "$TARGET_SP_OBJECT_ID" ${EVERYDAY_OBJECT_ID:-}; do
        retry 8 5 az keyvault set-policy -n "$KEY_VAULT" \
          --object-id "$kv_oid" \
          --secret-permissions get list set delete >/dev/null
        ok "Granted $kv_oid get/list/set/delete on Key Vault $KEY_VAULT"
      done
    fi
  fi
fi

# ── What to do with it ────────────────────────────────────────────────────────

if (( CONSENT_PENDING )); then
  warn "Azure prerequisites are NOT complete: admin consent is still needed for"
  warn "integration app $INTEGRATION_CLIENT_ID (Application.ReadWrite.OwnedBy)."
else
  ok "Azure prerequisites ready"
fi
cat <<EOF

Feed these to terraform/workload_credentials:

  export TF_VAR_azure_integration_client_secret="\$(jq -r .password $SECRET_FILE)"

  terraform -chdir=terraform/workload_credentials apply \\
    -var enable_azure=true \\
    -var azure_tenant_id='$TENANT_ID' \\
    -var azure_integration_client_id='$INTEGRATION_CLIENT_ID' \\
    -var azure_integration_sp_object_id='$INTEGRATION_SP_OBJECT_ID' \\
    -var azure_target_application_object_id='$TARGET_OBJECT_ID'

The module will also set the app ownership itself unless you pass
-var azure_manage_target_ownership=false. This script has already done it, so either is
fine — the operation is idempotent.

Then in the dashboard: Settings -> Preview features -> Workload Credentials -> Configure,
and set azure_subscription_id to $SUBSCRIPTION_ID if it is not already. The lease does
NOT carry a subscription, so a minted credential with none configured is refused rather
than used.
EOF
