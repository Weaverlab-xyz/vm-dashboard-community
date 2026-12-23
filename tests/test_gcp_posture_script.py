"""scripts/posture/Repair-GcpPosture.ps1 reports by default and refuses unsafe changes.

The script is run for real under PowerShell 7 with a fake ``gcloud`` command that records
every mutating call, so the assertions are about what would reach Google Cloud. Where
``pwsh`` is not installed, only the text check runs.

Run: python tests/test_gcp_posture_script.py   (or under pytest)
"""
import os
import shutil
import subprocess
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPT = os.path.join(_ROOT, "scripts", "posture", "Repair-GcpPosture.ps1")
_APP = "app@demo-project.iam.gserviceaccount.com"
_FIXER = "fixer@demo-project.iam.gserviceaccount.com"
_EDITOR = f"roles/editor=serviceAccount:{_APP}"

_FAKE = r"""
function gcloud {
  $global:LASTEXITCODE = 0
  $line = $args -join ' '
  $sa = { param($n) "$n@demo-project.iam.gserviceaccount.com" }
  $answer = switch -Regex ($line) {
    '^config list' { @{core=@{account=(& $sa 'fixer')}}; break }
    '^projects get-iam-policy' { @{etag='x';bindings=@(
      @{role='roles/owner';members=@('user:owner@example.com')},
      @{role='roles/editor';members=@("serviceAccount:$(& $sa 'app')",'serviceAccount:123@cloudservices.gserviceaccount.com')},
      @{role='roles/editor';members=@('user:temp@example.com');condition=@{title='ends';expression='request.time < timestamp("2030-01-01T00:00:00Z")'}},
      @{role='roles/iam.securityAdmin';members=@("serviceAccount:$(& $sa 'fixer')")},
      @{role='roles/iam.serviceAccountTokenCreator';members=@('group:devs@example.com')})}; break }
    '^iam service-accounts list' { ,@(@{email=(& $sa 'app')},@{email=(& $sa 'fixer')}); break }
    '^iam service-accounts keys list .*app@' { ,@(@{name='projects/p/serviceAccounts/a/keys/key1';validAfterTime='2024-01-01T00:00:00Z'}); break }
    '^iam service-accounts keys list' { ,@(@{name='projects/p/serviceAccounts/f/keys/key2';validAfterTime='2024-01-01T00:00:00Z'}); break }
    '^iam service-accounts get-iam-policy .*app@|^iam service-accounts get-iam-policy app@' {
      @{bindings=@(@{role='roles/iam.serviceAccountUser';members=@('allAuthenticatedUsers')})}; break }
    '^iam service-accounts get-iam-policy' { @{etag='x'}; break }
    default { Add-Content $env:FAKE_LOG $line }
  }
  if ($answer) { ConvertTo-Json $answer -Depth 50 }
}
"""


def _run(args):
    """(exit code, output, the mutating calls, backup files) or None without PowerShell."""
    pwsh = os.environ.get("PWSH") or shutil.which("pwsh")
    if not pwsh:
        print("SKIP: pwsh is not installed")
        return None
    with tempfile.TemporaryDirectory() as tmp:
        log, wrapper = os.path.join(tmp, "calls"), os.path.join(tmp, "run.ps1")
        with open(wrapper, "w", encoding="utf-8") as fh:
            fh.write(f"{_FAKE}\n& '{_SCRIPT}' -ProjectId demo-project {args}\n")
        env = dict(os.environ, HOME=tmp, USERPROFILE=tmp, FAKE_LOG=log, NO_COLOR="1",
                   DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1")
        p = subprocess.run([pwsh, "-NoProfile", "-File", wrapper], env=env, text=True,
                           capture_output=True, timeout=120)
        calls = open(log, encoding="utf-8").read() if os.path.exists(log) else ""
        # Saved by default in the home folder, never in the folder it runs from.
        backups = os.path.join(tmp, "posture-backups")
        saved = os.listdir(backups) if os.path.isdir(backups) else []
        return p.returncode, p.stdout + p.stderr, calls, saved


def test_apply_is_opt_in():
    text = open(_SCRIPT, encoding="utf-8").read()
    assert "[switch]$Apply" in text and "if (-not $Apply)" in text


def test_the_report_finds_each_weakness_and_changes_nothing():
    r = _run("")
    if r is None:
        return
    code, out, calls, saved = r
    assert code == 0, out
    # The binding that ends and Google's own service agent are not standing admin.
    assert "Admin on the project with no end date: 3" in out, out
    assert "temp@example.com" not in out and "Not listed: 1" in out, out
    assert "act as every service account in the project: 1" in out, out
    assert "Service accounts that hold admin: 2" in out and "allAuthenticatedUsers" in out, out
    assert "or more): 2" in out, out
    assert calls == "" and not saved, (calls, saved)


def test_a_named_change_needs_apply():
    args = f"-DisableKey '{_APP}:key1' -RemoveBinding '{_EDITOR}'"
    r = _run(args)
    if r is None:
        return
    assert r[0] == 0 and r[2] == "" and not r[3] and "Add -Apply" in r[1], r
    code, out, calls, saved = _run(args + " -Apply")
    assert code == 0, out
    assert f"keys disable key1 --iam-account={_APP} --project=demo-project" in calls, calls
    assert (f"remove-iam-policy-binding demo-project --member=serviceAccount:{_APP} "
            "--role=roles/editor --condition=None") in calls, calls
    assert len(saved) == 1, saved


def test_unsafe_changes_are_refused_before_any_change():
    good = f"-DisableKey '{_APP}:key1'"
    cases = [
        f"{good},'{_FIXER}:key2'",                                          # its own key
        f"{good},'{_APP}:nope'",                                            # unknown key
        f"{good} -RemoveBinding 'roles/iam.securityAdmin=serviceAccount:{_FIXER}'",   # itself
        f"{good} -RemoveBinding 'roles/editor=serviceAccount:123@cloudservices.gserviceaccount.com'",
        f"{good} -RemoveBinding 'roles/editor=user:temp@example.com'",      # conditional
        f"{good} -RemoveBinding 'roles/owner=user:owner@example.com'",      # the last owner
        f"{good} -RemoveBinding 'roles/viewer=user:owner@example.com'",     # no such binding
        f"{good} -RemoveBinding 'roles/editor'",                            # no member
    ]
    for args in cases:
        r = _run(args + " -Apply")
        if r is None:
            return
        assert r[0] != 0 and "Nothing was changed" in r[1] and r[2] == "" and not r[3], (args, r)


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
