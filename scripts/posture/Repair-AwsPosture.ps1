#Requires -Version 7.0
<#
.SYNOPSIS
    Report weak IAM posture in one AWS account and, with -Apply, repair what you name.

.DESCRIPTION
    Without -Apply nothing changes: the script prints what it found and what it would do.
    Findings never turn into changes by themselves. You name the access keys, policies and
    role to act on, after reading the report.

    Reported:
      - IAM users who hold admin, or can grant themselves more access;
      - active access keys older than -StaleKeyDays, with when each was last used;
      - roles a GitHub Actions workflow can assume without being held to one repository and
        one branch or environment.

    Every run is refused if the credentials belong to an account other than
    -ExpectedAccountId. A change is also refused, before anything is changed, in the
    organization's management account, to the IAM user this script signs in as, or if a
    name does not match what is in the account.

    Permission boundaries, SCPs and policy conditions are not evaluated, so a user listed
    here may be able to do less than the report says.

    Needs PowerShell 7 (Windows, Linux or macOS) and the AWS CLI v2. To report:
    iam:GetAccountAuthorizationDetails, iam:ListAccessKeys, iam:GetAccessKeyLastUsed and
    organizations:DescribeOrganization. To repair, as needed: iam:UpdateAccessKey,
    iam:DetachUserPolicy and iam:UpdateAssumeRolePolicy. Use a separate identity for repairs
    rather than widening the dashboard's own.

.PARAMETER DisableAccessKey
    Access key IDs to make inactive. Reversible: aws iam update-access-key --status Active.

.PARAMETER DetachUserPolicy
    Managed policies to detach from users, each as user:policy-arn. Inline policies are
    reported, never deleted.

.PARAMETER GitHubRole
    A role whose GitHub trust to narrow. Its current trust policy is saved to -BackupPath first.

.PARAMETER GitHubSubject
    The one token subject -GitHubRole may trust, exactly as GitHub issues it, for example
    repo:acme/app:ref:refs/heads/main or repo:acme/app:environment:production.

.PARAMETER BackupPath
    Folder for the policy saved before a change, created if missing. The default is
    posture-backups in your home folder, because the file names real accounts and must not
    end up in a repository.

.EXAMPLE
    ./Repair-AwsPosture.ps1 -ExpectedAccountId 111122223333 -AwsProfile demo

.EXAMPLE
    ./Repair-AwsPosture.ps1 -ExpectedAccountId 111122223333 -AwsProfile demo `
        -DetachUserPolicy 'svc-old:arn:aws:iam::aws:policy/AdministratorAccess' -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d{12}$')][string]$ExpectedAccountId,
    [string]$AwsProfile,
    [ValidateRange(1, 3650)][int]$StaleKeyDays = 90,
    [string[]]$DisableAccessKey = @(),
    [string[]]$DetachUserPolicy = @(),
    [string]$GitHubRole,
    [string]$GitHubSubject,
    [string]$BackupPath = (Join-Path $HOME 'posture-backups'),
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$GitHubIssuer = 'token.actions.githubusercontent.com'
# Any one of these on yourself is a way to more access.
$SelfGrant = 'iam:AttachUserPolicy', 'iam:PutUserPolicy', 'iam:AddUserToGroup', 'iam:CreatePolicyVersion',
             'iam:SetDefaultPolicyVersion', 'iam:AttachGroupPolicy', 'iam:PutGroupPolicy', 'iam:UpdateAssumeRolePolicy'

function Invoke-Aws {
    $common = @('--output', 'json')
    if ($AwsProfile) { $common += '--profile', $AwsProfile }
    $out = aws @args @common
    if ($LASTEXITCODE -ne 0) { throw "aws $($args[0..1] -join ' ') failed (exit $LASTEXITCODE)" }
    if ($out) { $out | Out-String | ConvertFrom-Json -Depth 50 }
}

function Get-PolicyRisk([object]$Document) {
    # What an Allow in this policy document would let its holder do, or nothing.
    foreach ($st in @($Document.Statement)) {
        if ($st.Effect -ne 'Allow' -or -not $st.Action) { continue }
        $actions = @($st.Action)
        $all = @($actions | Where-Object { $_ -in '*', 'iam:*' })
        if ($all.Count) { return "admin ($($all[0]))" }
        $hit = @($SelfGrant | Where-Object { $want = $_; $actions | Where-Object { $want -like $_ } })
        if ($hit.Count) { return "can change access ($($hit -join ', '))" }
    }
}

function Get-GitHubTrustProblem([object]$Statement) {
    # Why this trust statement is too broad, or nothing when it is held to exact subjects.
    $subjects = @()
    foreach ($op in @($Statement.Condition.PSObject.Properties | Where-Object { $_ })) {
        foreach ($key in @($op.Value.PSObject.Properties)) {
            if ($key.Name -ne "${GitHubIssuer}:sub") { continue }
            if ($op.Name -notmatch '^(ForAnyValue:)?String(Equals|Like)(IgnoreCase)?$') { return "a $($op.Name) condition to check by hand" }
            $subjects += @($key.Value)
        }
    }
    if (-not $subjects.Count) { return 'any GitHub repository' }
    foreach ($s in $subjects) {
        $repo = ($s -split ':')[1]
        if ($s -notmatch '^repo:' -or $repo -match '[*?]') { return "more than one repository ($s)" }
        if ($s -match '[*?]') { return "any matching branch, tag or pull request ($s)" }
    }
}

function Get-GitHubStatement([object]$Role) {
    @($Role.AssumeRolePolicyDocument.Statement) | Where-Object {
        $_.Effect -eq 'Allow' -and @($_.Principal.Federated) -like "*oidc-provider/$GitHubIssuer" }
}

# ── Which account is this? ────────────────────────────────────────────────────
$me = Invoke-Aws sts get-caller-identity
if ($me.Account -ne $ExpectedAccountId) {
    throw "These credentials are for account $($me.Account), not $ExpectedAccountId. Nothing was read or changed."
}
$callerUser = if ($me.Arn -match ':user/(?:.*/)?([^/]+)$') { $Matches[1] } else { '' }
Write-Host "Account $($me.Account) as $($me.Arn)" -ForegroundColor Cyan

# ── Read ──────────────────────────────────────────────────────────────────────
$iam = Invoke-Aws iam get-account-authorization-details --filter User Role Group LocalManagedPolicy AWSManagedPolicy
$policyRisk = @{}
foreach ($p in @($iam.Policies)) {
    $doc = (@($p.PolicyVersionList) | Where-Object IsDefaultVersion | Select-Object -First 1).Document
    if ($doc) { $policyRisk[$p.Arn] = Get-PolicyRisk $doc }
}
$groups = @{}
foreach ($g in @($iam.GroupDetailList)) { if ($g) { $groups[$g.GroupName] = $g } }

$riskyUsers = @(); $keys = @()
foreach ($u in @($iam.UserDetailList)) {
    if (-not $u) { continue }
    $attached = @($u.AttachedManagedPolicies | Where-Object { $_ } | ForEach-Object { @{ from = 'attached'; policy = $_ } })
    $inline = @($u.UserPolicyList | Where-Object { $_ } | ForEach-Object { @{ from = 'inline'; policy = $_ } })
    foreach ($name in @($u.GroupList | Where-Object { $_ })) {
        $attached += @($groups[$name].AttachedManagedPolicies | Where-Object { $_ } | ForEach-Object { @{ from = "group $name"; policy = $_ } })
        $inline += @($groups[$name].GroupPolicyList | Where-Object { $_ } | ForEach-Object { @{ from = "group $name, inline"; policy = $_ } })
    }
    foreach ($a in $attached) {
        if ($risk = $policyRisk[$a.policy.PolicyArn]) {
            $riskyUsers += [pscustomobject]@{ User = $u.UserName; Risk = $risk; Through = "$($a.from): $($a.policy.PolicyArn)" } }
    }
    foreach ($i in $inline) {
        if ($risk = Get-PolicyRisk $i.policy.PolicyDocument) {
            $riskyUsers += [pscustomobject]@{ User = $u.UserName; Risk = $risk; Through = "$($i.from): $($i.policy.PolicyName)" } }
    }
    foreach ($k in @((Invoke-Aws iam list-access-keys --user-name $u.UserName).AccessKeyMetadata)) {
        if (-not $k) { continue }
        $used = (Invoke-Aws iam get-access-key-last-used --access-key-id $k.AccessKeyId).AccessKeyLastUsed.LastUsedDate
        $keys += [pscustomobject]@{ User = $u.UserName; AccessKeyId = $k.AccessKeyId; Status = $k.Status
                                    AgeDays = [int]([datetime]::UtcNow - ([datetime]$k.CreateDate).ToUniversalTime()).TotalDays
                                    LastUsed = $(if ($used) { ([datetime]$used).ToString('yyyy-MM-dd') } else { 'never' }) }
    }
}
$broadRoles = @(foreach ($r in @($iam.RoleDetailList)) {
    if (-not $r) { continue }
    foreach ($st in Get-GitHubStatement $r) {
        if ($why = Get-GitHubTrustProblem $st) { [pscustomobject]@{ Role = $r.RoleName; Trusts = $why } } }
})
$staleKeys = @($keys | Where-Object { $_.Status -eq 'Active' -and $_.AgeDays -ge $StaleKeyDays })

function Show-Finding([string]$Title, [object[]]$Rows) {
    Write-Host "`n$Title`: $($Rows.Count)" -ForegroundColor $(if ($Rows.Count) { 'Yellow' } else { 'Green' })
    if ($Rows.Count) { $Rows | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host }
}
Show-Finding 'IAM users who hold admin or can change access' $riskyUsers
Show-Finding "Active access keys $StaleKeyDays days old or more" $staleKeys
Show-Finding 'Roles GitHub Actions can assume too broadly' $broadRoles

# ── Check every requested change before making any ─────────────────────────────
$refused = @(); $plan = @()
foreach ($id in $DisableAccessKey) {
    $k = $keys | Where-Object AccessKeyId -EQ $id
    if (-not $k) { $refused += "access key $id was not found in this account"; continue }
    if ($k.User -eq $callerUser) { $refused += "$id belongs to $callerUser, the user this script signs in as"; continue }
    if ($k.Status -ne 'Active') { continue }
    $plan += @{ text = "disable access key $id of $($k.User)"
                call = 'iam', 'update-access-key', '--user-name', $k.User, '--access-key-id', $id, '--status', 'Inactive' }
}
foreach ($pair in $DetachUserPolicy) {
    $name, $arn = $pair -split ':', 2
    $u = @($iam.UserDetailList) | Where-Object UserName -EQ $name
    if (-not $arn -or -not $u) { $refused += "'$pair' is not user:policy-arn for a user in this account"; continue }
    if ($name -eq $callerUser) { $refused += "$name is the user this script signs in as"; continue }
    if ($arn -notin @($u.AttachedManagedPolicies.PolicyArn)) { $refused += "$arn is not attached directly to $name"; continue }
    $plan += @{ text = "detach $arn from $name"
                call = 'iam', 'detach-user-policy', '--user-name', $name, '--policy-arn', $arn }
}
if ([bool]$GitHubRole -ne [bool]$GitHubSubject) {
    $refused += 'give -GitHubRole and -GitHubSubject together'
} elseif ($GitHubRole) {
    $role = @($iam.RoleDetailList) | Where-Object RoleName -EQ $GitHubRole
    $trust = @(if ($role) { Get-GitHubStatement $role })
    if ($GitHubSubject -notmatch '^repo:[^:*?]+/[^:*?]+:(ref:refs/(heads|tags)/|environment:)[^*?]+$') {
        $refused += "'$GitHubSubject' must name one repository and one branch, tag or environment, with no wildcard"
    } elseif (-not $trust.Count) {
        $refused += "$GitHubRole was not found, or does not trust GitHub Actions"
    } else {
        $before = $role.AssumeRolePolicyDocument | ConvertTo-Json -Depth 50
        foreach ($st in $trust) {
            # Drop the old subject and audience wherever they are, keep every other condition.
            $cond = [ordered]@{}
            foreach ($op in @($st.Condition.PSObject.Properties | Where-Object { $_ })) {
                $rest = [ordered]@{}
                foreach ($key in @($op.Value.PSObject.Properties)) {
                    if ($key.Name -notin "${GitHubIssuer}:sub", "${GitHubIssuer}:aud") { $rest[$key.Name] = $key.Value } }
                if ($rest.Count) { $cond[$op.Name] = $rest }
            }
            if (-not $cond.Contains('StringEquals')) { $cond['StringEquals'] = [ordered]@{} }
            $cond['StringEquals']["${GitHubIssuer}:aud"] = 'sts.amazonaws.com'
            $cond['StringEquals']["${GitHubIssuer}:sub"] = $GitHubSubject
            $st | Add-Member -NotePropertyName Condition -NotePropertyValue $cond -Force
        }
        $after = $role.AssumeRolePolicyDocument | ConvertTo-Json -Depth 50
        $plan += @{ text = "let $GitHubRole trust only $GitHubSubject"
                    call = 'iam', 'update-assume-role-policy', '--role-name', $GitHubRole
                    before = $before; after = $after }
    }
}
if ($plan.Count) {
    $master = ''
    try { $master = (Invoke-Aws organizations describe-organization).Organization.MasterAccountId }
    catch { $refused += 'could not tell whether this is the organization''s management account (organizations:DescribeOrganization)' }
    if ($master -eq $me.Account) { $refused += 'this is the organization''s management account; repair it by hand' }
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
foreach ($step in $plan) {
    $call = $step.call; $file = $null
    try {
        if ($step.after) {
            $null = New-Item -ItemType Directory -Path $BackupPath -Force
            $backup = Join-Path $BackupPath "$GitHubRole-trust-$([datetime]::UtcNow.ToString('yyyyMMddHHmmss')).json"
            Set-Content -Path $backup -Value $step.before
            Write-Host "  previous trust policy saved to $backup"
            $file = New-TemporaryFile
            Set-Content -Path $file -Value $step.after
            $call += '--policy-document', "file://$($file.FullName)"
        }
        Invoke-Aws @call
    } finally { if ($file) { Remove-Item $file } }
    Write-Host "  done: $($step.text)" -ForegroundColor Green
}
