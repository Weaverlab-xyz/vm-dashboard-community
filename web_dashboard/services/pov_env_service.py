"""POV environment lifecycle: provision, power, destroy.

Platform-agnostic. Everything platform-specific goes through the adapter resolved from
``lab_platforms``; this module never imports ``skytap_service`` directly, which is what
makes the second platform an adapter module rather than a second orchestrator.

Slice 3 covers a *running environment with a broker agent inside it and no PAM wiring
yet*. The Gateway and Resource Broker installs and the per-VM Password Safe / PRA wire-up
land in later slices — their columns already exist on the row so they need no migration.

The broker step is the first one that is **best-effort inside the provision**: an
environment that is up and reachable but has no agent in it is still a POV, still billing
and still reapable, so failing the whole provision over it would trade a fixable gap for a
destroyed environment. It records why on the row and the POV page offers a re-run.

The ordering rule that matters most is in :func:`run_env_provision` step 2: **the row is
persisted with the platform's id before anything else can fail.** An environment that
exists on the platform and not in this database is the one failure mode nothing can clean
up automatically, and every other step is written to be re-runnable around it.
"""
from __future__ import annotations

import logging
from datetime import datetime

from sqlalchemy.orm import Session

from ..database import PovEnvironment, PovEnvironmentVM, SessionLocal
from . import (job_service, lab_platforms, pov_accessor_entitle, pov_accessor_service,
               pov_broker, pov_credentials, pov_entitle_agent, pov_gateway,
               pov_resource_broker, pov_share, pov_use_cases, pov_vendor_access,
               pov_wireup)
from ..utils.clock import utcnow

logger = logging.getLogger(__name__)

# Dashboard-side lifecycle. Distinct from the platform's runstate: an environment can be
# `active` here and `suspended` there, which is the normal resting state for a POV nobody
# is using.
STATUS_PROVISIONING = "provisioning"
STATUS_ACTIVE = "active"
STATUS_DESTROYING = "destroying"
STATUS_DESTROYED = "destroyed"
STATUS_FAILED = "failed"

# Statuses a power or destroy request may act on. An unrecognised status is REFUSED rather
# than assumed safe, so a state added later can only ever make this do less.
_ACTIONABLE = frozenset((STATUS_ACTIVE, STATUS_FAILED))


def _now() -> datetime:
    return utcnow()


def get(db: Session, env_id: str) -> PovEnvironment | None:
    return db.query(PovEnvironment).filter(PovEnvironment.id == env_id).first()


def owned_by(env: PovEnvironment, user) -> bool:
    """Is this POV the user's OWN: assigned to them, or created by them?

    The one definition behind the `pov_own` scope (api/pov_gates.py), so "own" cannot mean
    one thing for writing and another for destroying.

      * Assigned: named in the user's POV access picker (`User.pov_env_ids`). An EMPTY
        picker assigns nothing -- the opposite of what it means for visibility, where empty
        is "every POV", and deliberately so.
      * Created: `created_by` is their username. That is what lets a presenter run the POV
        they just made without anyone editing their picker first.
    """
    if env is None or user is None:
        return False
    if env.id in (getattr(user, "pov_env_ids_list", None) or []):
        return True
    username = getattr(user, "username", None)
    return bool(username) and env.created_by == username


def _adapter(env: PovEnvironment):
    return lab_platforms.adapter(env.platform)


def _fail(db: Session, env: PovEnvironment, job_id: str, message: str) -> None:
    """Record a failure in both places an operator will look.

    A failed job surfaces only its ``error_message``, so the remedy has to be inside that
    string rather than in a log line nobody will read.
    """
    env.status = STATUS_FAILED
    env.error_message = message
    db.commit()
    job_service.set_failed(db, job_id, message)


# ── provision ────────────────────────────────────────────────────────────────

async def run_env_provision(job_id: str, meta: dict) -> None:
    """Create an environment from a template and bring it up.

    Steps, in the order they must happen:

      1. preflight — refuse before anything exists
      1b. record the environment id, if the platform can predict it
      2. create, and PERSIST THE ID IMMEDIATELY
      3. name it and set the idle timer
      4. power on, and wait for it to settle
      5. read back the VMs
      6. install and enrol the broker agent — best-effort, and only ever AFTER 4

    Step 6 cannot move earlier. It hands the guest a fifteen-minute enrolment code, and a
    first boot is not bounded; injecting before the power-on gives the VM a code that
    expired while it was starting.
    """
    db = SessionLocal()
    try:
        env = get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return

        try:
            mod = _adapter(env)
        except lab_platforms.LabPlatformError as exc:
            _fail(db, env, job_id, str(exc))
            return

        # 1. Preflight. Everything checkable before a resource exists, checked here.
        if not mod.configured():
            _fail(db, env, job_id,
                  f"{env.platform} is not configured — add its credentials in "
                  f"Settings → Integrations, then destroy this row and try again.")
            return

        # 1b. If the platform can say what the environment's id WILL be, record it now.
        #
        # Skytap cannot — it mints an id — so this is skipped there and step 2 stays the
        # first moment an id exists. A cloud can: its environment is a tag derived from
        # this POV's own name, so the id is knowable before a single resource exists. That
        # matters because a cloud create is N API calls, not one, and a failure at VM three
        # of five leaves real resources behind. With the id already on the row, Destroy and
        # the reaper both find them; without it, the comment on step 2 — "failing without
        # the id is how an orphan is created" — describes exactly what would happen.
        predict = getattr(mod, "environment_id_for", None)
        if predict is not None:
            try:
                env.platform_environment_id = predict(env.name)
                db.commit()
            except Exception as exc:  # noqa: BLE001
                _fail(db, env, job_id,
                      f"could not derive an environment id from the name {env.name!r}: "
                      f"{exc}")
                return

        job_service.update_progress(db, job_id, 5, "Creating the environment…")

        # 2. Create, then persist the id BEFORE anything else can fail.
        try:
            created = await mod.create_environment(
                env.template_id, name=env.name, project_id=env.project_id or "")
        except Exception as exc:  # noqa: BLE001
            _fail(db, env, job_id,
                  f"could not create the environment from template "
                  f"{env.template_id}: {exc}")
            return

        env.platform_environment_id = created.get("id") or ""
        env.runstate = created.get("runstate") or ""
        env.region = created.get("region") or env.region
        db.commit()
        job_service.set_cloud_resource_id(db, job_id, env.platform_environment_id)
        job_service.update_progress(
            db, job_id, 25,
            f"Created {env.platform} environment {env.platform_environment_id}")

        # 3. The idle timer. Best-effort: an environment that is up but will not
        # auto-suspend costs money, which is worth a loud warning and not worth
        # destroying a working environment over.
        idle = int(meta.get("suspend_on_idle_seconds") or 0)
        if idle > 0 and lab_platforms.supports(env.platform, "idle_suspend"):
            try:
                await mod.update_environment(env.platform_environment_id,
                                             {"suspend_on_idle": idle})
                job_service.append_job_log(
                    db, job_id, f"Idle suspend set to {idle // 60} minutes.")
            except Exception as exc:  # noqa: BLE001
                logger.warning("POV %s: could not set suspend_on_idle", env.id,
                               exc_info=True)
                job_service.append_job_log(
                    db, job_id,
                    f"WARNING: could not set the idle timer ({exc}). The environment "
                    f"will keep running until it is suspended by hand.")
        elif idle > 0 and lab_platforms.supports(env.platform, "dashboard_idle_suspend"):
            # Nothing to push: the dashboard is the timer, and the row is where it reads
            # the window from (pov_reconcile.sweep_idle).
            env.suspend_on_idle_seconds = idle
            db.commit()
            job_service.append_job_log(
                db, job_id,
                f"Idle suspend set to {idle // 60} minutes: the dashboard stops this "
                f"environment once every VM's CPU and network have been quiet that long.")

        # 4. Power on and wait. The wait is the long part of this job.
        job_service.update_progress(db, job_id, 40, "Powering on…")
        try:
            await mod.set_runstate(env.platform_environment_id, "running")
            settled = await mod.wait_for_runstate(env.platform_environment_id, "running")
            env.runstate = settled.get("runstate") or ""
            db.commit()
        except Exception as exc:  # noqa: BLE001
            # The environment EXISTS. Leave the row pointing at it so Destroy can reap
            # it — failing without the id is how an orphan is created.
            _fail(db, env, job_id,
                  f"the environment was created ({env.platform_environment_id}) but did "
                  f"not come up: {exc}. Destroy it from the POV page to reclaim it.")
            return

        # 5. Read the VMs back.
        job_service.update_progress(db, job_id, 80, "Reading the environment's VMs…")
        try:
            await refresh_vms(db, env)
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: VM read-back failed", env.id, exc_info=True)
            job_service.append_job_log(
                db, job_id,
                f"WARNING: the environment is running but its VMs could not be read "
                f"({exc}). Refresh the POV page to try again.")

        env.status = STATUS_ACTIVE
        env.error_message = None
        db.commit()

        # 6. The broker agent. Deliberately after the status flip: everything above this
        # point decides whether the environment is usable, and this step decides only
        # whether the dashboard can reach into it. A broker failure must not put a
        # running environment in front of an operator as `failed`.
        await _install_broker(db, env, job_id)

        count = db.query(PovEnvironmentVM).filter(
            PovEnvironmentVM.environment_id == env.id).count()
        job_service.set_completed(db, job_id, {
            "environment_id": env.id,
            "platform_environment_id": env.platform_environment_id,
            "runstate": env.runstate,
            "vm_count": count,
            "broker_agent_id": env.broker_agent_id or "",
        })
    finally:
        db.close()


async def _install_broker(db: Session, env: PovEnvironment, job_id: str) -> None:
    """Step 6, with the failure swallowed on purpose.

    A POV with no broker is incomplete, not broken. The reason goes on the row — where the
    POV page renders it next to a Broker button that re-runs exactly this — and into the
    job log, because a warning that only exists in a container log is a warning nobody
    reads.
    """
    job_service.update_progress(db, job_id, 90, "Installing the POV control node agent…")
    try:
        summary = await pov_broker.ensure_broker(db, env, job_id=job_id)
        job_service.append_job_log(db, job_id, summary)
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: broker install failed", env.id, exc_info=True)
        pov_broker.record_broker_error(db, env, str(exc))
        job_service.append_job_log(
            db, job_id,
            f"WARNING: the environment is up but its control node agent is not: {exc}")


async def refresh_vms(db: Session, env: PovEnvironment) -> int:
    """Re-read the platform's VM list into ``pov_environment_vms``.

    Upsert by ``platform_vm_id``, and prune what the platform no longer reports — but
    **never on an empty read**. A transient error that returned zero VMs would otherwise
    delete every row, taking the PAM artifact columns with it, and the sync would record
    success. That is a bug this codebase has already paid for once.

    Because it upserts rather than rebuilds, the columns the platform does not report —
    ``login_username``, ``os_family_override`` and the PAM artifacts — survive a refresh.
    A prune still takes them with the row, which is why the empty-read guard matters.
    """
    mod = _adapter(env)
    detail = await mod.get_environment(env.platform_environment_id)
    vms = detail.get("vms") or []

    env.runstate = detail.get("runstate") or env.runstate

    if not vms:
        logger.info("POV %s: platform reported no VMs; leaving existing rows alone",
                    env.id)
        db.commit()
        return 0

    existing = {v.platform_vm_id: v for v in db.query(PovEnvironmentVM).filter(
        PovEnvironmentVM.environment_id == env.id).all()}

    seen = set()
    for raw in vms:
        vm_id = str(raw.get("id") or "")
        if not vm_id:
            continue
        seen.add(vm_id)
        row = existing.get(vm_id)
        if row is None:
            row = PovEnvironmentVM(environment_id=env.id, platform_vm_id=vm_id)
            db.add(row)
        row.name = raw.get("name") or ""
        # The platform's own answer, overwritten on every refresh — which is exactly why
        # an operator's correction lives in `os_family_override` and not here. Read
        # `row.guest_os`, never this column, anywhere a decision depends on the OS.
        row.os_family = raw.get("os_family") or ""
        row.runstate = raw.get("runstate") or ""
        row.private_ip = raw.get("private_ip") or ""
        row.published_services_list = raw.get("published_services") or []

    for vm_id, row in existing.items():
        if vm_id not in seen:
            db.delete(row)

    db.commit()
    # A cloud template's demo-cell roles, onto the rows that do not have an answer yet.
    # After the commit so a new row exists to seed; never over an operator's answer.
    from . import pov_cell_roles
    pov_cell_roles.seed_from_template(db, env)
    return len(seen)


class VmLoginError(Exception):
    """The per-VM login override could not be set. Operator-facing."""


def set_vm_login(db: Session, env: PovEnvironment, vm_id: str, username: str,
                 password: str | None = None) -> str:
    """Set the login this guest's runs use. Returns a job-log line.

    **On a platform that stores credentials (Skytap, Azure)** it is a **username**, and
    nothing else: which of the guest's stored credentials to use. The password is still
    read live off the lab platform at the moment of every run and is still stored nowhere
    in this database — which is the whole reason slice 5b holds no Windows credential, and
    is not weakened by recording which of several accounts was meant. A password sent here
    is refused rather than ignored.

    Blank clears it, and blank is the normal state there: it means "decide by guest OS",
    which is the right answer for every guest whose box holds the ``root`` or
    ``administrator`` its template promised. See ``services/pov_credentials.pick``.

    **On a platform that stores none (AWS, GCP, OCI)** it is the login itself: the username
    on the row and the password encrypted in the config space, beside the installer key.
    ``password=None`` leaves the stored one as it is, so renaming the account does not
    demand retyping it; ``""`` clears it. Clearing the username clears both, because a
    password for no account is nothing a run can use.

    Survives a ``refresh_vms`` because that upserts by ``platform_vm_id`` rather than
    rebuilding the rows — the same property the PAM artifact columns rely on.
    """
    row = db.query(PovEnvironmentVM).filter(
        PovEnvironmentVM.environment_id == env.id,
        PovEnvironmentVM.platform_vm_id == str(vm_id or "").strip()).first()
    if row is None:
        raise VmLoginError(
            "this POV has no such VM. Re-read its VMs from the platform and try again.")

    manual = pov_resource_broker.manual_login(env)
    if password is not None and not manual:
        raise VmLoginError(
            f"{env.platform} holds this guest's credentials and they are read from it on "
            f"every run, so no password is stored here. Set only the username, and only "
            f"to choose between several stored logins.")

    wanted = (username or "").strip()
    if not wanted:
        if password:
            raise VmLoginError(
                f"set the username for {row.name or vm_id} along with its password.")
        row.login_username = None
        db.commit()
        if manual:
            pov_resource_broker.set_login_password(env, row.platform_vm_id, "")
            return (f"Cleared the login on {row.name or vm_id}; runs against it will be "
                    f"refused until one is set.")
        return (f"Cleared the login override on {row.name or vm_id}; its runs will choose "
                f"by guest OS again.")

    if not pov_credentials.valid_username(wanted):
        # Refused at the form rather than at the run. A value the selector could never
        # match would turn every subsequent run on this guest into the refusal this
        # control exists to end.
        raise VmLoginError(
            f"{wanted!r} is not a login name this dashboard can match against a stored "
            f"credential. Use the account name as the lab platform records it — "
            f"'administrator', 'root', or a qualified form like 'CORP\\administrator'.")

    row.login_username = wanted
    db.commit()
    if not manual:
        logger.info("POV %s: VM %s pinned to the stored login %s", env.id, vm_id, wanted)
        return f"{row.name or vm_id} will use the stored login {wanted}."

    if password is not None:
        pov_resource_broker.set_login_password(env, row.platform_vm_id, password)
    # The username is not a secret and is logged; the password never is.
    logger.info("POV %s: VM %s login set to %s", env.id, vm_id, wanted)
    if pov_resource_broker.has_login_password(env, row.platform_vm_id):
        return f"{row.name or vm_id} will log in as {wanted}."
    return (f"{row.name or vm_id} will log in as {wanted} once its password is set.")


class VmOsError(Exception):
    """The per-VM OS override could not be set. Operator-facing."""


# The two families this dashboard knows how to reach a guest on. Not a wider set: a
# third value would reintroduce the blank this control exists to end, one refusal later.
_OS_FAMILIES = ("linux", "windows")


def set_vm_os(db: Session, env: PovEnvironment, vm_id: str, family: str) -> str:
    """Say what this guest runs when the lab platform would not. Returns a job-log line.

    The platform's own answer stays in ``os_family``, untouched. This is a second column
    rather than a correction, because ``refresh_vms`` rewrites that one from the platform
    every time — see ``PovEnvironmentVM.os_family_override``.

    Blank clears the override and is the normal state: it hands the answer back to the
    platform. This does not soften the "never guess an OS" rule that every POV selector
    follows — ``skytap_service._os_family`` still returns "" rather than guess, and a
    blank family is still refused everywhere. It gives an operator the only remedy those
    refusals ever had, which on a template the platform will not classify is otherwise
    "recreate the POV with a different name".
    """
    row = db.query(PovEnvironmentVM).filter(
        PovEnvironmentVM.environment_id == env.id,
        PovEnvironmentVM.platform_vm_id == str(vm_id or "").strip()).first()
    if row is None:
        raise VmOsError(
            "this POV has no such VM. Re-read its VMs from the platform and try again.")

    wanted = (family or "").strip().lower()
    if not wanted:
        row.os_family_override = None
        db.commit()
        return (f"Cleared the OS override on {row.name or vm_id}; it reports "
                f"{row.os_family or 'nothing'} again.")

    if wanted not in _OS_FAMILIES:
        raise VmOsError(
            f"{family!r} is not an OS this dashboard can reach a guest on. Use "
            f"'linux' or 'windows', or clear it to believe the platform.")

    row.os_family_override = wanted
    db.commit()
    logger.info("POV %s: VM %s pinned to os_family %s (platform said %r)",
                env.id, vm_id, wanted, row.os_family or "")
    return f"{row.name or vm_id} is recorded as {wanted}."


# ── power ────────────────────────────────────────────────────────────────────

# How long a single guest gets to reach the state it was asked for. Skytap's own
# environment wait allows thirty minutes; one guest never needs that.
VM_RUNSTATE_TIMEOUT_S = 900
VM_RUNSTATE_POLL_S = 10


async def _wait_for_vm_runstate(env: PovEnvironment, vm_id: str, target: str,
                                timeout_s: float | None = None,
                                poll_s: float | None = None) -> dict:
    """Poll the platform until ONE guest reports ``target``; return that guest.

    Not ``wait_for_runstate``: that one waits for every VM in the environment to agree,
    which a single-guest change never produces. Skytap's "busy" and a cloud's transitional
    states are simply "not yet"; a guest that vanishes is an error, because a Stop that
    waited forever on a deleted VM would hold a worker slot for the full timeout.
    """
    import asyncio
    import time
    # Read at call time, not bound as defaults, so a test can shorten them.
    timeout_s = VM_RUNSTATE_TIMEOUT_S if timeout_s is None else timeout_s
    poll_s = VM_RUNSTATE_POLL_S if poll_s is None else poll_s
    mod = _adapter(env)
    deadline = time.monotonic() + max(1, timeout_s)
    seen = ""
    while True:
        detail = await mod.get_environment(env.platform_environment_id)
        found = next((v for v in detail.get("vms") or []
                      if str(v.get("id") or "") == vm_id), None)
        if found is None:
            raise RuntimeError(f"the platform no longer reports VM {vm_id}")
        seen = (found.get("runstate") or "").lower()
        if seen == target:
            return found
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"VM {vm_id} was still {seen or 'in an unknown state'} after "
                f"{int(timeout_s // 60)} minutes; the platform may have refused the change")
        await asyncio.sleep(poll_s)


async def _run_vm_power(db: Session, env: PovEnvironment, job_id: str, meta: dict) -> None:
    """The one-guest half of ``run_env_power``: ``meta['vm_id']`` names the guest.

    The same ``pov_env_power`` job type as the whole-environment change on purpose: the
    in-flight guard, the retry policy and the reconcile sweeps already key on it, so a VM
    change and an environment change cannot run over each other.

    Deliberately skips the Password Safe power attributes. ``after_pov_power`` follows the
    ENVIRONMENT's settled runstate onto every wired guest, and one guest's state is not it.
    """
    vm_id = str(meta.get("vm_id") or "").strip()
    target = (meta.get("runstate") or "").strip().lower()
    row = db.query(PovEnvironmentVM).filter(
        PovEnvironmentVM.environment_id == env.id,
        PovEnvironmentVM.platform_vm_id == vm_id).first()
    if row is None:
        job_service.set_failed(db, job_id, f"VM {vm_id!r} is not one of this POV's guests.")
        return
    label = row.name or vm_id
    # A cloud has no suspend; the page's Suspend word means a stop there, as it does for
    # the whole environment, and the guest reports "stopped".
    settle = target
    if env.platform in lab_platforms.CLOUD_PLATFORMS:
        from . import pov_cloud_env
        settle = pov_cloud_env.cloud_runstate(target)
    mod = _adapter(env)
    job_service.update_progress(db, job_id, 10, f"Requesting {target} on {label}…")
    try:
        await mod.set_vm_runstate(env.platform_environment_id, vm_id, target)
        await _wait_for_vm_runstate(env, vm_id, settle)
    except Exception as exc:  # noqa: BLE001
        job_service.set_failed(db, job_id, f"could not take {label} to {target!r}: {exc}")
        return
    # Rows and the environment's own runstate, off the platform: the Runstate column and
    # the header must not keep showing what this job just changed.
    try:
        await refresh_vms(db, env)
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: VM power done but the refresh failed: %s", env.id, exc)
    job_service.set_completed(db, job_id, {"environment_id": env.id, "vm_id": vm_id,
                                           "runstate": settle})


async def run_env_power(job_id: str, meta: dict) -> None:
    """Change an environment's runstate and wait for it to settle.

    With ``vm_id`` in the job metadata it changes that one guest instead.
    """
    db = SessionLocal()
    try:
        env = get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return
        target = (meta.get("runstate") or "").strip().lower()
        mod = _adapter(env)

        if meta.get("vm_id"):
            if not env.platform_environment_id:
                job_service.set_failed(
                    db, job_id,
                    "this environment was never created on the platform, so there is "
                    "nothing to power on or off.")
                return
            await _run_vm_power(db, env, job_id, meta)
            return

        if not env.platform_environment_id:
            job_service.set_failed(
                db, job_id,
                "this environment was never created on the platform, so there is "
                "nothing to power on or off.")
            return

        job_service.update_progress(db, job_id, 10, f"Requesting {target}…")
        try:
            await mod.set_runstate(env.platform_environment_id, target)
            settled = await mod.wait_for_runstate(env.platform_environment_id, target)
        except Exception as exc:  # noqa: BLE001
            job_service.set_failed(db, job_id, f"could not reach {target!r}: {exc}")
            return

        env.runstate = settled.get("runstate") or ""
        db.commit()
        # The guests' own rows, off the platform: an environment-level suspend/start
        # moves every VM, and the Runstate column must not keep the old answer.
        settled_state = env.runstate
        try:
            await refresh_vms(db, env)
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: env power done but the VM refresh failed: %s",
                           env.id, exc)
        # The state this job waited for outranks a read that may lag behind it.
        if settled_state and env.runstate != settled_state:
            env.runstate = settled_state
            db.commit()
        job_service.set_completed(db, job_id,
                                  {"environment_id": env.id, "runstate": env.runstate})
        # The SETTLED runstate, not the requested one: Password Safe follows what the
        # platform reached. Every wired guest, in the POV's own tenant; never raises.
        from . import ps_power_attrs
        await ps_power_attrs.after_pov_power(db, job_id, env, env.runstate)
    finally:
        db.close()


# ── adding VMs to a live environment ─────────────────────────────────────────

async def run_env_add_vms(job_id: str, meta: dict) -> None:
    """Copy VMs from a template into an environment that already exists.

    The runbook motion this exists for is the strongest demo in BeyondTrust's Skytap
    Password Safe POC: use case 18 adds two guests and a batch of AD users to a running
    environment and shows the existing Smart Rules onboard all of it with nothing edited.
    Use case 15 wants the same call for a Password Safe Cache guest that template Part 1
    does not carry.

    Four steps, and the last two are the reason this is a job rather than an endpoint:

    1. the platform merge, which is asynchronous;
    2. a wait for the environment to settle out of ``busy``;
    3. ``refresh_vms``, so the new guests exist as rows before anything can reference them;
    4. optionally powering the environment on — the copies arrive **stopped** even when
       everything around them is running, and an SE who did not notice would be looking at
       a Smart Rule that "did not work" on a guest that was never up.

    Deliberately does NOT re-broker. The agent's ``policy.yaml`` is written at enrolment,
    so a new guest is not a Config-Management target until somebody presses Broker — and
    doing it here would silently re-enrol the agent in the middle of a live POV, which is a
    much bigger side effect than the one it would save. The completion note says so
    instead.
    """
    db = SessionLocal()
    try:
        env = get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return
        if not env.platform_environment_id:
            job_service.set_failed(
                db, job_id,
                "this environment was never created on the platform, so there is nothing "
                "to add VMs to.")
            return

        if not lab_platforms.supports(env.platform, "vm_add"):
            label = lab_platforms.capabilities(env.platform).get("label", env.platform)
            job_service.set_failed(
                db, job_id,
                f"{label} cannot add VMs to an environment that already exists. Its VM "
                f"set is whatever created it.")
            return

        template_id = str(meta.get("template_id") or "").strip()
        vm_ids = [str(v).strip() for v in (meta.get("vm_ids") or []) if str(v).strip()]
        power_on = bool(meta.get("power_on"))
        mod = _adapter(env)

        job_service.update_progress(db, job_id, 10,
                                    f"Copying {len(vm_ids)} VM(s) into {env.name}…")
        try:
            await mod.add_vms(env.platform_environment_id, template_id, vm_ids)
        except Exception as exc:  # noqa: BLE001
            job_service.set_failed(db, job_id, f"the platform refused the copy: {exc}")
            return

        # The copy leaves the environment `busy`, and `refresh_vms` reads through that
        # perfectly well — but a caller that powers on next needs it settled, and reading
        # the VM list mid-copy can return the old set. So wait either way.
        job_service.update_progress(db, job_id, 40, "Waiting for the copy to finish…")
        try:
            settled = await mod.get_environment(env.platform_environment_id)
            target = (settled.get("runstate") or "").strip().lower()
            if target in ("", "busy"):
                # Settle on whatever it was doing. `wait_for_runstate` refuses a state it
                # was not asked for, so ask for the one the environment already reports
                # rather than guessing at "running".
                target = (env.runstate or "stopped").strip().lower()
            settled = await mod.wait_for_runstate(env.platform_environment_id, target)
        except Exception as exc:  # noqa: BLE001
            # Non-fatal: the VMs are copied either way, and failing here would report a
            # completed copy as a failure and invite somebody to run it twice.
            logger.warning("POV %s: the environment did not settle after the copy",
                           env.id, exc_info=True)
            job_service.append_job_log(
                db, job_id,
                f"NOTE: the copy was accepted but the environment did not settle "
                f"({type(exc).__name__}). Re-check the platform before adding more.")
            settled = {}

        job_service.update_progress(db, job_id, 70, "Re-reading the VM list…")
        try:
            count = await refresh_vms(db, env)
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: could not re-read VMs after the copy", env.id,
                           exc_info=True)
            job_service.set_failed(
                db, job_id,
                f"the VMs were copied but this dashboard could not re-read the "
                f"environment ({type(exc).__name__}). Press Re-check on the POV list.")
            return

        if power_on:
            job_service.update_progress(db, job_id, 85, "Powering the environment on…")
            try:
                await mod.set_runstate(env.platform_environment_id, "running")
                settled = await mod.wait_for_runstate(env.platform_environment_id,
                                                      "running")
            except Exception as exc:  # noqa: BLE001
                logger.warning("POV %s: power-on after the copy failed", env.id,
                               exc_info=True)
                job_service.append_job_log(
                    db, job_id,
                    f"NOTE: the VMs were copied but the environment did not power on "
                    f"({type(exc).__name__}). Start it from the POV list.")

        env.runstate = (settled or {}).get("runstate") or env.runstate
        db.commit()

        job_service.append_job_log(
            db, job_id,
            "The new guests are not Config-Management targets yet: the control node agent's "
            "policy is written at enrolment. Press Rebuild control node on the POV to grant them, and "
            "tick them on the VMs tab first if you want to run anything on them.")
        job_service.set_completed(db, job_id, {
            "environment_id": env.id,
            "added": len(vm_ids),
            "vm_count": count,
            "runstate": env.runstate,
        })
    finally:
        db.close()


# ── destroy ──────────────────────────────────────────────────────────────────

async def run_env_destroy(job_id: str, meta: dict) -> None:
    """Delete the environment from the platform and mark the row destroyed.

    The removals run sharpest-credential-first: the PRA vendor group, then the Entitle
    integration that mints accessors, then the accessor logins, then the share link, then
    the PRA jump items, then the Resource Broker state, the Gateway, the broker agent, and
    finally the platform side. The vendor group leads because its holder is outside both
    this account and this dashboard — it is a session into the customer's network. The
    jump items sit after the things somebody outside can be holding but before everything
    that removes what they were resolved through. The property they all rely on is kept
    here: **the platform delete is reached even when an earlier step fails**, because a
    half-torn-down POV that keeps billing is the worse outcome.

    The row is marked ``destroyed`` rather than deleted. It is the inventory record of
    something that existed, and the job row alongside it is never pruned by age.
    """
    db = SessionLocal()
    try:
        env = get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return

        env.status = STATUS_DESTROYING
        db.commit()

        problems: list[str] = []

        # First, and it removes nothing: the use-case record is the account of what this
        # POV was FOR, and the row it hangs off is kept rather than deleted for exactly
        # that reason. The one thing the destroy owes it is the summary, in the log, at
        # the moment somebody is closing the evaluation out.
        job_service.append_job_log(db, job_id, pov_use_cases.destroy_note(db, env))

        # The PRA vendor group first, ahead of even the Entitle integration, and for a
        # sharper version of the same argument. Of the doors a POV holds open, this is the
        # only one whose holder is neither in this account nor in this dashboard: a vendor
        # user is a live session into the customer's own network. The tenant is still
        # fully resolvable here, which is the other thing this step needs. It never raises.
        job_service.append_job_log(db, job_id, await pov_vendor_access.teardown(db, env))

        # The Entitle integration that MINTS accessors goes before the accessors do, and
        # that order is the point rather than housekeeping: while it is live, Entitle can
        # mint a new accessor, so removing the logins first races a destroy against a
        # grant and can leave one created after the step that removed them. Shut the tap,
        # then drain. It never raises.
        job_service.append_job_log(db, job_id, await pov_accessor_entitle.teardown(db, env))

        # The accessor logins next, and they take the position the share link used to
        # hold. That position belongs to whatever a person OUTSIDE the
        # account can be holding — and an accessor is that, but it is a credential into
        # THIS DASHBOARD rather than a door into a lab, so its window is the one worth
        # making shortest. Like the share teardown below, it never raises.
        job_service.append_job_log(db, job_id, pov_accessor_service.teardown(db, env))

        # The share link next. Same argument, one step less sharp.
        job_service.append_job_log(db, job_id, await pov_share.teardown(db, env))

        # The PRA jump items next, and they are the only teardown step that reaches a
        # CUSTOMER'S appliance — so it runs while the tenant is still resolvable and
        # before anything else has been cleared out from under it.
        try:
            job_service.append_job_log(db, job_id, await pov_wireup.teardown(db, env))
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: PRA wire-up teardown failed", env.id, exc_info=True)
            job_service.append_job_log(
                db, job_id,
                f"WARNING: the PRA jump items could not be removed ({exc}). They are in "
                f"the customer's appliance — remove them by hand.")

        # The Resource Broker next: it is purely local state (a stored installer key and
        # an id), so it cannot fail in a way worth stopping for, and clearing a customer's
        # key is the part that matters most.
        try:
            job_service.append_job_log(db, job_id, pov_resource_broker.teardown(db, env))
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: resource broker teardown failed", env.id,
                           exc_info=True)
            job_service.append_job_log(
                db, job_id, f"WARNING: could not clear the Resource Broker state ({exc}).")

        # The OT HMI adapter's integration, before the agent token below: it is
        # agent-brokered, and its teardown reads the agent's name off this row, which the
        # token teardown clears.
        try:
            from . import pov_ot_adapter
            line = await pov_ot_adapter.teardown(db, env)
            if line:
                job_service.append_job_log(db, job_id, line)
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: OT adapter teardown failed", env.id, exc_info=True)
            job_service.append_job_log(
                db, job_id,
                f"WARNING: could not clear the OT HMI adapter ({exc}). Check the Entitle "
                f"tenant for a leftover integration.")

        # The Entitle agent's token next, and it goes here rather than with the wire-up
        # above for a reason worth stating: the integrations must be gone BEFORE the agent
        # they route through, or Entitle is left holding integrations that name a dead
        # agent. Destroying the token is also the step that keeps the NAME free — Entitle
        # refuses to mint a name it already holds and cannot read the value back, so a
        # survivor wedges the next POV that derives the same one.
        try:
            job_service.append_job_log(
                db, job_id, await pov_entitle_agent.teardown(db, env))
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: entitle agent teardown failed", env.id, exc_info=True)
            job_service.append_job_log(
                db, job_id,
                f"WARNING: could not clear the Entitle agent state ({exc}). Check the "
                f"tenant for a leftover agent token.")

        # The Gateway before the broker that runs it, and both before the platform.
        # Reversed, the removal job would be queued on an agent that has just been
        # revoked and could never lease it.
        try:
            job_service.append_job_log(db, job_id, pov_gateway.teardown(db, env))
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: gateway teardown failed", env.id, exc_info=True)
            # Not a `problem`: the environment delete below takes the container with it,
            # and the PRA-side node is a customer-appliance object this dashboard never
            # created. Blocking the reaping of a billing environment on tidying somebody
            # else's appliance is the wrong trade.
            job_service.append_job_log(
                db, job_id,
                f"WARNING: the Gateway could not be removed cleanly ({exc}). The "
                f"environment delete takes the container; retire the node in PRA by hand.")

        # The PRA Gateway object itself, but only when this dashboard created it — a
        # pasted-key Gateway is the customer's and stays. After the jump items above,
        # because PRA deletes every Asset a Gateway owns with it. It never raises.
        job_service.append_job_log(db, job_id, await pov_gateway.retire(db, env))

        # The broker agent goes next. It is an enrolled principal that can lease work;
        # deleting its VM out from under it leaves a row that keeps polling from a machine
        # that no longer exists, and whatever job it holds running nowhere.
        try:
            job_service.append_job_log(db, job_id, pov_broker.teardown(db, env))
        except Exception as exc:  # noqa: BLE001
            logger.warning("POV %s: broker teardown failed", env.id, exc_info=True)
            problems.append(f"control node agent teardown failed: {exc}")

        if env.platform_environment_id:
            job_service.update_progress(db, job_id, 50,
                                        "Deleting the environment from the platform…")
            try:
                mod = _adapter(env)
                await mod.delete_environment(env.platform_environment_id)
                # Said out loud, in the one place that survives the row being archived.
                # The Skytap delete spent six environments reporting a success it had not
                # had, and the job log of every one of those destroys was silent about the
                # platform step entirely — the evidence was only ever in a container log.
                job_service.append_job_log(
                    db, job_id,
                    f"deleted {env.platform} environment "
                    f"{env.platform_environment_id} and everything in it")
            except Exception as exc:  # noqa: BLE001
                problems.append(f"platform delete failed: {exc}")
        else:
            job_service.append_job_log(
                db, job_id,
                "No platform environment was ever created; nothing to delete there.")

        # Its VM rows go with it. They describe an environment that no longer exists,
        # and keeping them would put phantom VMs in the inventory.
        db.query(PovEnvironmentVM).filter(
            PovEnvironmentVM.environment_id == env.id).delete()

        if problems:
            # The row stays visible and still carries its platform id, so a re-run can
            # finish the job. Marking it destroyed here would hide a live environment.
            _fail(db, env, job_id,
                  "; ".join(problems) + " — the environment may still exist on the "
                  "platform. Re-run Destroy once the cause is cleared.")
            return

        env.status = STATUS_DESTROYED
        env.runstate = ""
        env.error_message = None
        db.commit()
        job_service.set_completed(db, job_id, {"environment_id": env.id,
                                               "status": STATUS_DESTROYED})
    finally:
        db.close()


def power_job_in_flight(db: Session, environment_id: str) -> bool:
    """Whether a power job is already queued or running for this POV.

    Scanned in Python rather than filtered in SQL because the environment id lives in the
    job's JSON metadata, and there is no JSON filter portable across SQLite and Postgres —
    the same constraint `database.py` cites for putting expiry on real columns. The set is
    tiny: only ACTIVE power jobs, across all POVs.

    Lives here rather than in one of its callers because there are two now — the reconcile
    sweeps and the accessor's Wake button — and "is something already changing this POV's
    power state?" is a lifecycle question, next to `may_act_on`.
    """
    from ..database import Job
    rows = (db.query(Job)
              .filter(Job.job_type == "pov_env_power",
                      Job.status.in_(job_service.ACTIVE_STATUSES))
              .all())
    return any(r.metadata_dict.get("environment_id") == environment_id for r in rows)


def may_act_on(env: PovEnvironment) -> tuple[bool, str]:
    """Whether a power/destroy request may proceed, and why not when it may not.

    An unrecognised status is refused rather than assumed safe — the same rule the expiry
    sweep follows, so a status added later can only ever make this do less.
    """
    if env.status in _ACTIONABLE:
        return True, ""
    if env.status == STATUS_PROVISIONING:
        return False, "this environment is still being provisioned"
    if env.status == STATUS_DESTROYING:
        return False, "this environment is already being destroyed"
    if env.status == STATUS_DESTROYED:
        return False, "this environment has already been destroyed"
    return False, f"this environment is in an unrecognised state ({env.status!r})"
