"""scripts/posture/Repair-AwsPosture.ps1 reports by default and refuses unsafe changes.

The script is run for real under PowerShell 7 with a fake ``aws`` command that records
every mutating call, so the assertions are about what would reach AWS. Where ``pwsh`` is
not installed, only the text check runs.

Run: python tests/test_aws_posture_script.py   (or under pytest)
"""
import json
import os
import shutil
import subprocess
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPT = os.path.join(_ROOT, "scripts", "posture", "Repair-AwsPosture.ps1")
_ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
_KEY = "KEY-OLD"
_ISSUER = "token.actions.githubusercontent.com"

_FAKE = r"""
$iss = 'token.actions.githubusercontent.com'
function aws {
  $global:LASTEXITCODE = 0
  $verb = "$($args[0]) $($args[1])"
  $trust = @{Version='2012-10-17';Statement=@(@{Effect='Allow';Action='sts:AssumeRoleWithWebIdentity'
    Principal=@{Federated="arn:aws:iam::111122223333:oidc-provider/$iss"}
    Condition=@{StringLike=@{"${iss}:sub"='repo:acme/*'};StringEquals=@{'aws:RequestedRegion'='us-east-1'}}})}
  $answer = switch ($verb) {
    'sts get-caller-identity' { @{Account='111122223333';Arn='arn:aws:iam::111122223333:user/ops/fixer'} }
    'organizations describe-organization' { @{Organization=@{MasterAccountId=$env:FAKE_MASTER}} }
    'iam get-account-authorization-details' { @{
      UserDetailList=@(
        @{UserName='svc-old';GroupList=@();AttachedManagedPolicies=@(@{PolicyArn='arn:aws:iam::aws:policy/AdministratorAccess'})
          UserPolicyList=@(@{PolicyName='self';PolicyDocument=@{Statement=@{Effect='Allow';Action='iam:Attach*';Resource='*'}}})},
        @{UserName='fixer';GroupList=@();AttachedManagedPolicies=@()},
        @{UserName='reader';GroupList=@();AttachedManagedPolicies=@()})
      GroupDetailList=@()
      RoleDetailList=@(@{RoleName='deploy';AssumeRolePolicyDocument=$trust},
        @{RoleName='open';AssumeRolePolicyDocument=@{Statement=@(@{Effect='Allow';Principal=$trust.Statement[0].Principal})}})
      Policies=@(@{Arn='arn:aws:iam::aws:policy/AdministratorAccess'
        PolicyVersionList=@(@{IsDefaultVersion=$true;Document=@{Statement=@(@{Effect='Allow';Action='*';Resource='*'})}})})} }
    'iam list-access-keys' {
      $id = @{'svc-old'='KEY-OLD';'fixer'='KEY-SELF'}[$args[3]]
      @{AccessKeyMetadata=@(if ($id) { @{AccessKeyId=$id;Status='Active';CreateDate='2024-01-01T00:00:00Z'} })} }
    'iam get-access-key-last-used' { @{AccessKeyLastUsed=@{}} }
    default {
      Add-Content $env:FAKE_LOG ($args -join ' ')
      $doc = $args | Where-Object { $_ -like 'file://*' }
      if ($doc) { Add-Content $env:FAKE_LOG ((Get-Content -Raw $doc.Substring(7) | ConvertFrom-Json -Depth 50) | ConvertTo-Json -Depth 50 -Compress) } }
  }
  if ($answer) { $answer | ConvertTo-Json -Depth 50 }
}
"""


def _run(args, account="111122223333", master="999999999999"):
    """(exit code, output, the mutating calls) or None without PowerShell."""
    pwsh = os.environ.get("PWSH") or shutil.which("pwsh")
    if not pwsh:
        print("SKIP: pwsh is not installed")
        return None
    with tempfile.TemporaryDirectory() as tmp:
        log, wrapper = os.path.join(tmp, "calls"), os.path.join(tmp, "run.ps1")
        with open(wrapper, "w", encoding="utf-8") as fh:
            fh.write(f"{_FAKE}\n& '{_SCRIPT}' -ExpectedAccountId {account} {args}\n")
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, FAKE_LOG=log, FAKE_MASTER=master, NO_COLOR="1",
                   DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1")
        p = subprocess.run([pwsh, "-NoProfile", "-File", wrapper], env=env, text=True,
                           capture_output=True, timeout=120)
        calls = open(log, encoding="utf-8").read() if os.path.exists(log) else ""
        # Saved by default in the home folder, never in the folder it runs from.
        backups = os.path.join(tmp, "posture-backups")
        saved = os.listdir(backups) if os.path.isdir(backups) else []
        assert len(saved) == calls.count("update-assume-role-policy"), (saved, calls)
        return p.returncode, p.stdout + p.stderr, calls


def _condition(calls):
    """The condition of the one statement in the trust policy that was sent."""
    statement, = json.loads(calls.splitlines()[-1])["Statement"]
    return statement["Condition"]


def test_apply_is_opt_in():
    text = open(_SCRIPT, encoding="utf-8").read()
    assert "[switch]$Apply" in text and "if (-not $Apply)" in text


def test_the_report_finds_each_weakness_and_changes_nothing():
    r = _run("")
    if r is None:
        return
    code, out, calls = r
    assert code == 0, out
    assert "who hold admin or can change access: 2" in out, out
    assert "days old or more: 2" in out and "too broadly: 2" in out, out
    assert "admin (*)" in out and "any GitHub repository" in out, out
    assert calls == "", calls


def test_a_named_change_needs_apply():
    args = f"-DisableAccessKey {_KEY} -DetachUserPolicy 'svc-old:{_ADMIN}'"
    r = _run(args)
    if r is None:
        return
    assert r[0] == 0 and r[2] == "" and "Add -Apply" in r[1], r
    code, out, calls = _run(args + " -Apply")
    assert code == 0, out
    assert f"--access-key-id {_KEY} --status Inactive" in calls, calls
    assert f"detach-user-policy --user-name svc-old --policy-arn {_ADMIN}" in calls, calls


def test_github_trust_is_narrowed_and_keeps_other_conditions():
    r = _run("-GitHubRole deploy -GitHubSubject repo:acme/app:ref:refs/heads/main -Apply")
    if r is None:
        return
    code, out, calls = r
    assert code == 0, out
    assert _condition(calls) == {"StringEquals": {
        "aws:RequestedRegion": "us-east-1",
        f"{_ISSUER}:aud": "sts.amazonaws.com",
        f"{_ISSUER}:sub": "repo:acme/app:ref:refs/heads/main"}}, calls
    # A trust with no condition at all is the worst case, and has nothing to keep.
    code, out, calls = _run("-GitHubRole open -GitHubSubject repo:acme/app:environment:prod -Apply")
    assert code == 0, out
    assert _condition(calls) == {"StringEquals": {
        f"{_ISSUER}:aud": "sts.amazonaws.com",
        f"{_ISSUER}:sub": "repo:acme/app:environment:prod"}}, calls


def test_unsafe_changes_are_refused_before_any_change():
    good = f"-DisableAccessKey {_KEY}"
    cases = [
        (f"{good},KEY-SELF -Apply", {}),                                  # its own key
        (f"{good},KEY-NONE -Apply", {}),                                  # unknown key
        (f"{good} -DetachUserPolicy reader:{_ADMIN} -Apply", {}),         # not attached
        (f"{good} -GitHubRole deploy -GitHubSubject 'repo:acme/*:ref:refs/heads/main' -Apply", {}),
        (f"{good} -GitHubRole deploy -Apply", {}),
        (f"{good} -Apply", {"master": "111122223333"}),                  # management account
        (f"{good} -Apply", {"account": "444455556666"}),                 # wrong account
    ]
    for args, kw in cases:
        r = _run(args, **kw)
        if r is None:
            return
        assert r[0] != 0 and r[2] == "", (args, kw, r)


if __name__ == "__main__":
    import sys
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok   {name}")
            except Exception as e:  # noqa: BLE001
                failures += 1
                print(f"FAIL {name}: {e}")
    sys.exit(1 if failures else 0)
