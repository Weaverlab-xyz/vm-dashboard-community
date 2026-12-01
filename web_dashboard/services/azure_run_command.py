"""Azure VM Run Command: an in-guest shell over the control plane.

The control-plane analog of aws_service.ssm_send_command. Moved out of azure_service.py, which
re-exports every name here, so `azure_service.vm_run_command` and the private names tests read
(`azure_service._RUN_CMD_MARKER`, `_parse_run_command_output`, ...) resolve exactly as before.

How this file reaches the rest of azure_service, and why it matters. Everything it needs from
there (the credential and client helpers, AzureError, the logger, the SDK model classes) is
looked up as `_az.NAME` AT CALL TIME, never bound with `from .azure_service import NAME`. The
tests patch those helpers on azure_service (`az._get_compute = fake`); a name bound at import
time here would keep pointing at the real one and the patch would silently stop reaching this
code. `_az` is bound at the bottom of the file so that either module can be imported first."""
import asyncio
import re
import time


# ── Azure VM Run Command (in-guest shell over the control plane) ──────────────
# The control-plane analog of aws_service.ssm_send_command: run a shell script in
# a VM's guest via the Azure VM agent (waagent) without any inbound path to the
# VM. Used to run the DB client on the shared jump VM for the Password Safe
# cloud-DB onboarding (managed-user creation + plugin key material).

_RUN_CMD_MARKER = "__PSRC__"

# Azure hands back the guest's output in one of two shapes, and which one arrives is
# decided by the GUEST OS rather than by the SDK call:
#
#   Windows (RunPowerShellScript) → two statuses, coded ComponentStatus/StdOut/succeeded
#                                   and ComponentStatus/StdErr/succeeded;
#   Linux   (RunShellScript)      → ONE status, coded ProvisioningState/succeeded (or
#                                   /failed), with BOTH streams packed into its single
#                                   message: "<verdict>\n[stdout]\n…\n[stderr]\n…".
#
# The clouddb jump VM is Ubuntu, so only the second shape ever reaches this module.
# Reading only the first is what made every Azure Password Safe cloud-DB onboarding
# fail identically with "status=Failed, rc=-1" and nothing after the colon: the exit
# marker AND the real error were both sitting in a message nobody parsed, so a run
# that had actually succeeded was indistinguishable from one that never started.
_STDOUT_SECTION = "[stdout]"
_STDERR_SECTION = "[stderr]"


def _split_packed_message(msg: str) -> tuple:
    """Split a Linux Run Command status message into (stdout, stderr).

    The verdict line ahead of ``[stdout]`` is kept on stderr rather than dropped: on a
    failed script it is the only place the guest's exit status appears ("failed to
    execute command: command terminated with exit status=100"), and on an
    extension-level failure — the script never ran at all — it is the entire diagnosis."""
    head, sep, rest = msg.partition(_STDOUT_SECTION)
    verdict = head.strip()
    if verdict.lower().startswith("enable succeeded"):
        verdict = ""          # the happy-path preamble carries no information
    if not sep:
        return "", verdict or msg.strip()
    out, sep2, err = rest.partition(_STDERR_SECTION)
    err = err.strip() if sep2 else ""
    return out.strip(), "\n".join(part for part in (verdict, err) if part)


def _parse_run_command_output(result) -> tuple:
    """Pull (stdout, stderr) out of a RunCommandResult's InstanceViewStatus list.

    Handles both shapes described above; the per-stream one wins when present."""
    stdout = stderr = packed = ""
    for st in (getattr(result, "value", None) or []):
        code = (getattr(st, "code", "") or "").lower()
        msg = getattr(st, "message", "") or ""
        if "stdout" in code:
            stdout = msg
        elif "stderr" in code:
            stderr = msg
        elif msg:
            packed = msg
    if not (stdout or stderr) and packed:
        return _split_packed_message(packed)
    return stdout, stderr


def _run_command_script(commands: list) -> list:
    """Wrap the caller's commands so the in-guest shell surfaces the real exit code
    despite Azure reporting ARM-level success even when the script fails: ``set -e``
    aborts on the first failure, and an EXIT trap prints the marker with that status.

    The marker is printed from a trap rather than as a trailing line precisely so a
    failure still reports a REAL exit code. A trailing ``echo`` only ever runs when
    everything succeeded, which left every in-guest failure sharing one uninformative
    rc of -1. Trap-printed, the marker is also the last thing on stdout either way,
    so it survives Run Command truncating output to the last 4 KB."""
    return (["set -e", f"""trap 'rc=$?; echo "{_RUN_CMD_MARKER}=$rc"' EXIT"""]
            + list(commands))


def _finalize_run_result(stdout: str, stderr: str) -> dict:
    """Turn parsed (stdout, stderr) into the ssm_send_command-shaped result: pull the
    exit-code marker out of stdout so callers get a real {status, response_code} and
    treat both clouds identically.

    Falls back to the exit status in Azure's own verdict line when the marker is
    missing — an older guest without the trap, or output truncated past it — so a
    caller's error message names a cause instead of the catch-all -1."""
    response_code = -1
    m = re.search(rf"{_RUN_CMD_MARKER}=(\d+)", stdout or "")
    if m:
        response_code = int(m.group(1))
        stdout = stdout.replace(m.group(0), "").rstrip()
    else:
        verdict = re.search(r"exit status=(\d+)", stderr or "")
        if verdict:
            response_code = int(verdict.group(1))
    return {
        "status": "Success" if response_code == 0 else "Failed",
        "response_code": response_code,
        "stdout": stdout,
        "stderr": stderr or "",
    }


# Azure serialises Run Command STRICTLY per VM: the action installs the
# RunCommandLinux extension, runs the script and removes it again, and a second
# invocation while that is in flight is rejected outright with HTTP 409 —
# "(Conflict) Run command extension execution is in progress. Please wait for
# completion before invoking a run command." There is no queue on Azure's side.
#
# The jump VM this module drives is SHARED by every cloud-database onboarding in a
# region, and the job runner happily has two `clouddb_ps_register` jobs in flight at
# once, so the collision is ordinary rather than exotic: two registrations claimed two
# seconds apart on 2026-09-02 put two run commands on `clouddb-jumpoint`, and the
# second job died on the 409 at 0s having done nothing. Waiting the other run out is
# the whole fix — it is a lock, not a fault, and the holder finishes in minutes.
#
# Deliberately a retry rather than an in-process lock: a lock is per WORKER PROCESS
# (see the process-local-state trap that has bitten this codebase before), so it would
# still let two replicas — or the app and the worker — collide, while the 409 itself is
# authoritative for every caller in the subscription.
_RUN_CMD_BUSY_MARKER = "run command extension execution is in progress"
_RUN_CMD_BUSY_WAIT = 900       # how long to wait out another run command, seconds
_RUN_CMD_BUSY_POLL = 15        # gap between attempts, seconds


class _RunCommandBusy(Exception):
    """Another run command owns this VM's run-command extension (Azure's 409)."""


def _is_run_command_busy(exc: Exception) -> bool:
    """Whether ``exc`` is Azure refusing a run command because one is already running.

    Matched on the message, not only on the 409 status: a resource group / VM name
    conflict is also a 409 here and must NOT be waited out."""
    return _RUN_CMD_BUSY_MARKER in str(exc).lower()


def _run_vm_command_sync(cred, sub_id: str, rg: str, vm_name: str,
                         commands: list, timeout: int, powershell: bool = False) -> dict:
    compute = _az._get_compute(cred, sub_id)
    # A Windows guest runs the lines as one PowerShell script, unwrapped: the exit-code
    # trap is bash. Its caller reads its own sentinel off stdout instead.
    run_input = (_az.RunCommandInput(command_id="RunPowerShellScript", script=list(commands))
                 if powershell else
                 _az.RunCommandInput(command_id="RunShellScript",
                                 script=_run_command_script(commands)))
    try:
        poller = compute.virtual_machines.begin_run_command(rg, vm_name, run_input)
    except Exception as e:
        if _is_run_command_busy(e):
            raise _RunCommandBusy(str(e)) from e
        raise
    result = poller.result(timeout=timeout)
    if not poller.done():
        # LROPoller.result(timeout=) does NOT abort the operation — it stops WAITING and
        # hands back whatever was last polled, which here parses into an empty result
        # and so reports the catch-all "Failed, rc=-1, no output". Say what actually
        # happened instead: the script is still running in the guest, which is also why
        # the next call to this VM will be met with the busy 409 above.
        raise _az.AzureError(
            f"Azure VM Run Command on {vm_name} was still running after {timeout}s — "
            f"the guest script has not finished (it keeps running on the VM). Nothing "
            f"was read back; retry once it completes.")
    stdout, stderr = _parse_run_command_output(result)
    return _finalize_run_result(stdout, stderr)


async def vm_run_powershell(rg: str, vm_name: str, script: str, *,
                            timeout: int = 600) -> dict:
    """Run a PowerShell ``script`` in a Windows VM's guest via Run Command and wait.

    Returns ``{status, response_code, stdout, stderr}`` like :func:`vm_run_command`, but
    ``status`` / ``response_code`` carry no in-guest exit code (there is no bash trap on
    Windows), so a caller decides success from what the script prints."""
    return await vm_run_command(rg, vm_name, script.splitlines(), timeout=timeout,
                                powershell=True)


async def vm_run_command(rg: str, vm_name: str, commands: list, *,
                         timeout: int = 300,
                         busy_timeout: int = _RUN_CMD_BUSY_WAIT,
                         powershell: bool = False) -> dict:
    """Run shell ``commands`` in a VM's guest via Azure VM Run Command and wait for
    the result. Returns ``{status, response_code, stdout, stderr}`` — the same shape
    as :func:`aws_service.ssm_send_command`: a non-Success status (or non-zero
    response_code) is surfaced to the caller rather than raised, so callers decide
    whether an in-guest failure is fatal. Only a transport/SDK error raises.

    A run command already executing on ``vm_name`` is waited out for up to
    ``busy_timeout`` seconds rather than raised (see the note above): the VM is shared,
    so "busy" is the normal state of a second concurrent onboarding, not a failure.
    The sleep is on the event loop, not in the SDK thread, so waiting here does not
    hold a slot in Azure's bounded pool."""
    deadline = time.monotonic() + max(0, busy_timeout)
    waited = False
    while True:
        try:
            cred, sub_id = await _az._ensure_creds()
            result = await _az._to_thread(
                _run_vm_command_sync, cred, sub_id, rg, vm_name, commands, timeout,
                powershell)
            if waited:
                _az.logger.info("Azure Run Command on %s started after waiting out another "
                            "run command", vm_name)
            return result
        except _RunCommandBusy as busy:
            if time.monotonic() >= deadline:
                raise _az.AzureError(
                    f"Azure VM Run Command on {vm_name} could not start: another run "
                    f"command has been executing on that VM for more than "
                    f"{busy_timeout}s. That VM is shared by every cloud-database "
                    f"onboarding in its region — either another onboarding is still "
                    f"running (retry when it finishes) or a previous one left a hung "
                    f"script behind, which restarting the VM clears.") from busy
            waited = True
            _az.logger.info("Azure Run Command on %s is busy (another run command is "
                        "executing) — retrying in %ss", vm_name, _RUN_CMD_BUSY_POLL)
            await asyncio.sleep(_RUN_CMD_BUSY_POLL)
        except _az.AzureError:
            raise
        except Exception as e:
            raise _az.AzureError(f"Azure VM Run Command on {vm_name} failed: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import azure_service as _az  # noqa: E402
