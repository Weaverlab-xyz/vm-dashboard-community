#Requires -Version 7.0
<#
.SYNOPSIS
    Report weak IAM posture in one Google Cloud project and, with -Apply, repair what you name.

.DESCRIPTION
    Without -Apply nothing changes: the script prints what it found and what it would do.
    Findings never turn into changes by themselves. You name the keys and role bindings to
    act on, after reading the report.

    Reported:
      - who holds Owner, Editor, Project IAM Admin or Security Admin on the project with no
        end date, and who can act as every service account in it;
      - service accounts that hold one of those admin roles, and who can act as each one;
      - enabled downloaded (user-managed) service account keys, and how old each one is.

    A change is refused, before anything is changed, if it would touch the identity this
    script signs in as or a service agent Google manages, leave the project with no user or
    group as Owner, or if a name does not match what is in the project.

    Only the project's own policy is read. Roles inherited from a folder or the
    organization, custom roles and deny policies are not evaluated.

    Needs PowerShell 7 (Windows, Linux or macOS) and the gcloud CLI. To report:
    roles/iam.securityReviewer on the project. To repair, as needed:
    iam.serviceAccountKeys.disable and resourcemanager.projects.setIamPolicy. Use a separate
    identity for repairs rather than widening the dashboard's own.

.PARAMETER DisableKey
    Downloaded keys to disable, each as service-account-email:key-id. Reversible:
    gcloud iam service-accounts keys enable.

.PARAMETER RemoveBinding
    Role bindings to remove from the project, each as role=member, for example
    roles/editor=serviceAccount:app@my-project.iam.gserviceaccount.com. The project's
    current policy is saved to -BackupPath first. Bindings with a condition are refused.

.PARAMETER BackupPath
    Folder for the policy saved before a change, created if missing. The default is
    posture-backups in your home folder, because the file names real accounts and must not
    end up in a repository.

.EXAMPLE
    ./Repair-GcpPosture.ps1 -ProjectId my-demo-project

.EXAMPLE
    ./Repair-GcpPosture.ps1 -ProjectId my-demo-project `
        -RemoveBinding 'roles/editor=serviceAccount:app@my-demo-project.iam.gserviceaccount.com' -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^([a-z0-9.-]+:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$')][string]$ProjectId,
    [string]$GcloudAccount,
    [ValidateRange(1, 3650)][int]$StaleKeyDays = 90,
    [string[]]$DisableKey = @(),
    [string[]]$RemoveBinding = @(),
    [string]$BackupPath = (Join-Path $HOME 'posture-backups'),
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$AdminRoles = 'roles/owner', 'roles/editor', 'roles/resourcemanager.projectIamAdmin', 'roles/iam.securityAdmin'
$ActAsRoles = 'roles/iam.serviceAccountTokenCreator', 'roles/iam.serviceAccountUser',
              'roles/iam.serviceAccountKeyAdmin', 'roles/iam.workloadIdentityUser'
# Accounts Google runs for its own services. Removing their roles breaks those services.
$ServiceAgent = '@cloudservices\.gserviceaccount\.com$|@gcp-sa-[^.@]+\.iam\.gserviceaccount\.com$|^serviceAccount:service-\d+@'

function Invoke-Gcloud {
    $common = @('--format=json', '--quiet')
    if ($GcloudAccount) { $common += "--account=$GcloudAccount" }
    $out = gcloud @args @common
    if ($LASTEXITCODE -ne 0) { throw "gcloud $($args[0..2] -join ' ') failed (exit $LASTEXITCODE)" }
    if ($out) { $out | Out-String | ConvertFrom-Json -Depth 50 }
}

function Get-Binding([object]$Policy, [string[]]$Role) {
    # One row per member of the named roles. A binding that ends is not standing access.
    foreach ($b in @($Policy.bindings | Where-Object { $_ -and $_.role -in $Role })) {
        if ($b.condition.expression -match 'request\.time\s*<') { continue }
        foreach ($m in @($b.members)) {
            [pscustomobject]@{ Role = $b.role; Member = $m
                               Condition = $(if ($b.condition) { "conditional: $($b.condition.title)" } else { '' }) } }
    }
}

# ── Who is this? ──────────────────────────────────────────────────────────────
$config = Invoke-Gcloud config list
$self = @($(if ($GcloudAccount) { $GcloudAccount } else { $config.core.account }),
          $config.auth.impersonate_service_account | Where-Object { $_ })
if (-not $self.Count) { throw 'gcloud has no active account; run gcloud auth login first.' }
Write-Host "Project $ProjectId as $($self -join ', acting as ')" -ForegroundColor Cyan

# ── Read ──────────────────────────────────────────────────────────────────────
$policy = Invoke-Gcloud projects get-iam-policy $ProjectId
$admins = @(Get-Binding $policy $AdminRoles)
$agents = @($admins | Where-Object Member -Match $ServiceAgent)
$standing = @($admins | Where-Object Member -NotMatch $ServiceAgent)
$actAsAny = @(Get-Binding $policy $ActAsRoles | Where-Object Member -NotMatch $ServiceAgent)

$keys = @(); $adminAccounts = @()
foreach ($sa in @(Invoke-Gcloud iam service-accounts list "--project=$ProjectId")) {
    $roles = @($standing | Where-Object Member -EQ "serviceAccount:$($sa.email)" | ForEach-Object Role)
    foreach ($k in @(Invoke-Gcloud iam service-accounts keys list "--iam-account=$($sa.email)" '--managed-by=user' "--project=$ProjectId")) {
        $keys += [pscustomobject]@{ ServiceAccount = $sa.email; KeyId = ($k.name -split '/')[-1]
                                    Disabled = [bool]$k.disabled; Admin = [bool]$roles.Count
                                    AgeDays = [int]([datetime]::UtcNow - ([datetime]$k.validAfterTime).ToUniversalTime()).TotalDays }
    }
    if ($roles.Count) {
        $who = @(Get-Binding (Invoke-Gcloud iam service-accounts get-iam-policy $sa.email "--project=$ProjectId") $ActAsRoles | ForEach-Object Member)
        $adminAccounts += [pscustomobject]@{
            ServiceAccount = $sa.email; Roles = $roles -join ', '
            Default = $sa.email -match '^\d+-compute@developer\.gserviceaccount\.com$|@appspot\.gserviceaccount\.com$'
            CanActAsIt = $(if ($who.Count) { ($who | Sort-Object -Unique) -join ', ' } else { 'no one granted on it' }) }
    }
}
$enabledKeys = @($keys | Where-Object { -not $_.Disabled } | Select-Object ServiceAccount, KeyId, Admin, AgeDays,
                 @{ n = 'Stale'; e = { $_.AgeDays -ge $StaleKeyDays } })

function Show-Finding([string]$Title, [object[]]$Rows) {
    Write-Host "`n$Title`: $($Rows.Count)" -ForegroundColor $(if ($Rows.Count) { 'Yellow' } else { 'Green' })
    if ($Rows.Count) { $Rows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host }
}
Show-Finding 'Admin on the project with no end date' $standing
Show-Finding 'Can act as every service account in the project' $actAsAny
Show-Finding 'Service accounts that hold admin' $adminAccounts
Show-Finding "Enabled downloaded keys (stale = $StaleKeyDays days or more)" $enabledKeys
if ($agents.Count) { Write-Host "Not listed: $($agents.Count) admin binding(s) of Google-managed service agents." }

# ── Check every requested change before making any ─────────────────────────────
$refused = @(); $plan = @(); $removing = @()
foreach ($pair in $DisableKey) {
    $email, $id = $pair -split ':', 2
    $k = $keys | Where-Object { $_.ServiceAccount -eq $email -and $_.KeyId -eq $id }
    if (-not $k) { $refused += "'$pair' is not service-account-email:key-id for a downloaded key in this project"; continue }
    if ($email -in $self) { $refused += "$email is the identity this script signs in as"; continue }
    if ($k.Disabled) { continue }
    $plan += @{ text = "disable key $id of $email"
                call = 'iam', 'service-accounts', 'keys', 'disable', $id, "--iam-account=$email", "--project=$ProjectId" }
}
foreach ($pair in $RemoveBinding) {
    $role, $member = $pair -split '=', 2
    $rows = @($policy.bindings | Where-Object { $_ -and $_.role -eq $role -and $member -and $member -in @($_.members) })
    if (-not $rows.Count) { $refused += "'$pair' is not role=member for a binding on this project"; continue }
    if (@($rows | Where-Object { $_.condition }).Count) { $refused += "$member holds $role with a condition; remove it by hand"; continue }
    if (($member -split ':', 2)[1] -in $self) { $refused += "$member is the identity this script signs in as"; continue }
    if ($member -match $ServiceAgent) { $refused += "$member is a service agent Google manages"; continue }
    if ($role -eq 'roles/owner') { $removing += $member }
    $plan += @{ text = "remove $role from $member"; policy = $true
                call = 'projects', 'remove-iam-policy-binding', $ProjectId, "--member=$member", "--role=$role", '--condition=None' }
}
if ($removing.Count) {
    $owners = @($policy.bindings | Where-Object { $_.role -eq 'roles/owner' -and -not $_.condition } | ForEach-Object { $_.members } |
                Where-Object { $_ -match '^(user|group):' -and $_ -notin $removing })
    if (-not $owners.Count) { $refused += 'this would leave the project with no user or group as Owner' }
}

Write-Host "`nChanges" -ForegroundColor Cyan
if (-not $plan.Count) { Write-Host '  none requested' }
foreach ($step in $plan) { Write-Host "  $($step.text)" }
if ($refused.Count) {
    foreach ($r in $refused) { Write-Host "  refused: $r" -ForegroundColor Red }
    throw 'Nothing was changed.'
}
if (-not $plan.Count) { return }
if (-not $Apply) { Write-Host 'Nothing was changed. Add -Apply to make these changes.' -ForegroundColor Yellow; return }
if (@($plan | Where-Object { $_.policy }).Count) {
    $null = New-Item -ItemType Directory -Path $BackupPath -Force
    $backup = Join-Path $BackupPath "$($ProjectId -replace ':', '_')-iam-policy-$([datetime]::UtcNow.ToString('yyyyMMddHHmmss')).json"
    $policy | ConvertTo-Json -Depth 50 | Set-Content -Path $backup
    Write-Host "  previous project policy saved to $backup"
}
foreach ($step in $plan) {
    $call = $step.call
    $null = Invoke-Gcloud @call
    Write-Host "  done: $($step.text)" -ForegroundColor Green
}
