#Requires -Version 7.0
<#
.SYNOPSIS
    Check what the dashboard's Privileged access page can read, before you validate it.

.DESCRIPTION
    Calls each Privileged access section's API on a running dashboard, the same calls the
    page makes, and prints one row per part of each answer: what was read, what was
    refused, and what failed. A refusal names the permission it needs, in the dashboard's
    own words, so one run shows every grant missing on every identity.

    Read-only. It sends GET requests only, with an administrator's personal access token
    (Settings → API Tokens). It never asks Insights for an AI explanation, so it spends no
    AI budget, though it does read through any cache the page would.

    A section whose preview is off answers 404 and is shown as "off". States other than
    ok, no_permission and error (not_configured, unlicensed, not_enabled, unchecked, ...)
    are shown as they are and do not fail the run.

    Exit code: 0 when nothing was refused or failed; 1 when any part is no_permission or
    error; 2 when the token was refused or the dashboard could not be reached.

.PARAMETER Url
    The dashboard's address, e.g. https://dashboard.example.com.

.PARAMETER Token
    An administrator's personal access token (vmcli_...), as a SecureString. Without it the
    VMDASH_TOKEN environment variable is used, or you are asked.

.PARAMETER Section
    Which sections to check. Default: all of them.

.PARAMETER AllowHttp
    Allow an http:// address (a dashboard on localhost). The token is then sent unencrypted.

.PARAMETER SkipCertificateCheck
    Accept a certificate the machine does not trust, such as one from a private CA.

.PARAMETER PassThru
    Write the rows as objects instead of a table, for Where-Object or Export-Csv.

.EXAMPLE
    ./Test-PrivilegedAccess.ps1 -Url https://dashboard.example.com

.EXAMPLE
    ./Test-PrivilegedAccess.ps1 -Url https://dashboard.example.com -Section aws,gcp -PassThru |
        Where-Object State -ne 'ok'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Url,
    [SecureString]$Token,
    [ValidateSet('aws', 'gcp', 'entra', 'entitle', 'insights')]
    [string[]]$Section = @('aws', 'gcp', 'entra', 'entitle', 'insights'),
    [switch]$AllowHttp,
    [switch]$SkipCertificateCheck,
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Print the reason and stop with 2: the run itself could not be made.
function Stop-Run([string]$Message) {
    $host.UI.WriteErrorLine($Message)
    exit 2
}

$base = $Url.TrimEnd('/')
if ($base -notmatch '^https?://') {
    Stop-Run "Url must start with https:// (or http:// with -AllowHttp): $Url"
}
if ($base.StartsWith('http://') -and -not $AllowHttp) {
    Stop-Run 'Refusing to send the token over http://. Use https://, or add -AllowHttp for a dashboard on localhost.'
}
if (-not $Token) {
    if ($env:VMDASH_TOKEN) {
        $Token = ConvertTo-SecureString $env:VMDASH_TOKEN -AsPlainText -Force
    } else {
        $Token = Read-Host -AsSecureString 'Administrator personal access token (vmcli_...)'
    }
}

# Answers that stop the run: the token, not a section, is the problem.
class StopRun : System.Exception { StopRun([string]$m) : base($m) {} }

function Invoke-Dashboard([string]$Path) {
    $params = @{
        Uri                = "$base$Path"
        Method             = 'Get'
        Authentication     = 'Bearer'
        Token              = $Token
        SkipHttpErrorCheck = $true
        StatusCodeVariable = 'code'
        Headers            = @{ Accept = 'application/json' }
    }
    if ($AllowHttp) { $params.AllowUnencryptedAuthentication = $true }
    if ($SkipCertificateCheck) { $params.SkipCertificateCheck = $true }
    try {
        $body = Invoke-RestMethod @params
    } catch {
        throw [StopRun]::new("Could not reach $base ($($_.Exception.Message)).")
    }
    if ($code -eq 401) { throw [StopRun]::new('The dashboard refused the token (401). Make a new one under Settings → API Tokens.') }
    if ($code -eq 403) { throw [StopRun]::new('The token is not an administrator''s (403). The Privileged access APIs are for administrators only.') }
    [pscustomobject]@{ Code = [int]$code; Body = $body }
}

function Get-Detail($Body) {
    if ($null -eq $Body) { return '' }
    if ($Body -is [string]) { return $Body }
    foreach ($name in 'detail', 'message') {
        if ($Body.PSObject.Properties[$name] -and $Body.$name) { return [string]$Body.$name }
    }
    ''
}

function New-Row([string]$Sec, [string]$Part, [string]$State, [string]$Detail) {
    [pscustomobject]@{ Section = $Sec; Part = $Part; State = $State; Detail = $Detail }
}

# A part is an object with a string state and a detail: the answer itself, and any such
# object inside it, however deep. A "<name>_state" string is a part too. Arrays are rows,
# not parts, and are never walked: their states (a Conditional Access policy's, an
# entitlement's) describe what was read, not whether it was. Nor is an object without a
# detail, such as one group's entry in the reach answer.
function Get-Parts([string]$Sec, $Obj, [string]$Path) {
    if ($Obj -isnot [System.Management.Automation.PSCustomObject]) { return }
    $props = $Obj.PSObject.Properties
    if ($props['state'] -and $props['state'].Value -is [string] -and ($props['detail'] -or -not $Path)) {
        New-Row $Sec ($Path ? $Path : '(read)') $Obj.state (Get-Detail $Obj)
    }
    foreach ($p in $props) {
        if ($p.Name -in 'findings', 'unchecked') { continue }
        $child = $Path ? "$Path.$($p.Name)" : $p.Name
        if ($p.Value -is [System.Management.Automation.PSCustomObject]) {
            Get-Parts $Sec $p.Value $child
        } elseif ($p.Name -like '*_state' -and $p.Value -is [string]) {
            $name = $p.Name.Substring(0, $p.Name.Length - 6)
            New-Row $Sec ($Path ? "$Path.$name" : $name) $p.Value ''
        }
    }
}

# ``Rows``, and the answer's ``Body`` when it was read (200).
function Read-Section([string]$Sec, [string]$Path, [string]$Label) {
    $r = Invoke-Dashboard $Path
    if ($r.Code -eq 404) {
        return [pscustomobject]@{ Body = $null; Rows = @(New-Row $Sec $Label 'off' 'The preview is off, or this dashboard does not have it.') }
    }
    if ($r.Code -ne 200) {
        return [pscustomobject]@{ Body = $null; Rows = @(New-Row $Sec $Label 'error' "HTTP $($r.Code): $(Get-Detail $r.Body)") }
    }
    $got = @(Get-Parts $Sec $r.Body '')
    if (-not $got.Count) { $got = @(New-Row $Sec $Label 'error' 'The answer has no state: is this a vm-dashboard?') }
    [pscustomobject]@{ Body = $r.Body; Rows = $got }
}

$rows = [System.Collections.Generic.List[object]]::new()
$scopes = @{}
try {
    foreach ($sec in 'aws', 'gcp') {
        if ($sec -notin $Section) { continue }
        $got = Read-Section $sec "/api/$sec-privileged-access" '(read)'
        $rows.AddRange([object[]]$got.Rows)
        if ($got.Body) { $scopes[$sec] = [string]($sec -eq 'aws' ? $got.Body.account : $got.Body.project) }
    }
    if ('entra' -in $Section) {
        $r = Invoke-Dashboard '/api/entra-governance'
        if ($r.Code -eq 404) {
            $rows.Add((New-Row 'entra' '(directories)' 'off' 'The preview is off, or this dashboard does not have it.'))
        } elseif ($r.Code -ne 200) {
            $rows.Add((New-Row 'entra' '(directories)' 'error' "HTTP $($r.Code): $(Get-Detail $r.Body)"))
        } elseif (-not @($r.Body.directories).Count) {
            $rows.Add((New-Row 'entra' '(directories)' 'none' 'No Entra ID directory is registered (Directories).'))
        } else {
            foreach ($d in $r.Body.directories) {
                $sec = "entra:$($d.name)"
                $got = Read-Section $sec "/api/entra-governance/$([uri]::EscapeDataString($d.id))" '(read)'
                $rows.AddRange([object[]]$got.Rows)
                if ($got.Body -and -not $scopes['entra']) { $scopes['entra'] = [string]$d.tenant_id }
            }
        }
    }
    if ('entitle' -in $Section) {
        $got = Read-Section 'entitle' '/api/entitle-privileged' '(read)'
        $rows.AddRange([object[]]$got.Rows)
        if ($got.Body -and $got.Body.state -eq 'ok') {
            $reach = Read-Section 'entitle' '/api/entitle-privileged/reach' 'reach'
            foreach ($row in $reach.Rows) { $row.Part = $row.Part -eq '(read)' ? 'reach' : "reach.$($row.Part)" }
            $rows.AddRange([object[]]$reach.Rows)
        }
    }
    if ('insights' -in $Section) {
        foreach ($sec in 'aws', 'gcp', 'entra') {
            $q = "section=$sec&scope=$([uri]::EscapeDataString([string]$scopes[$sec]))"
            $got = Read-Section "insights:$sec" "/api/insights-privileged?$q" '(read)'
            if ($got.Rows[0].State -eq 'off') {
                $got.Rows[0].Section = 'insights'
                $rows.Add($got.Rows[0])
                break
            }
            $rows.AddRange([object[]]$got.Rows)
        }
    }
} catch [StopRun] {
    Stop-Run $_.Exception.Message
}

$refused = @($rows | Where-Object State -eq 'no_permission').Count
$failed = @($rows | Where-Object State -eq 'error').Count
if ($PassThru) {
    $rows
} else {
    $rows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Output
    Write-Output ("{0} parts: {1} ok, {2} not permitted, {3} failed, {4} other." -f $rows.Count,
        @($rows | Where-Object State -eq 'ok').Count, $refused, $failed,
        ($rows.Count - @($rows | Where-Object State -eq 'ok').Count - $refused - $failed))
}
exit ([int]($refused + $failed -gt 0))
