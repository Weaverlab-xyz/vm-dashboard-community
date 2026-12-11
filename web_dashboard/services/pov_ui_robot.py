"""The POV's UI robot: a browser container the control node's agent starts to do the two
setup steps the Password Safe and PRA APIs cannot.

Design, and why it is shaped this way: ``docs/profiles/pov/design/ui-robot.md``. In short:

* ``installer``  fetch the Resource Broker installer and its key from Password Safe, upload
  the installer to the active storage backend, stage the key on this POV.
* ``integration``  create the PRA to Password Safe integration in PRA.

**What the dashboard owns here.** The preflight, the job row, and the sealed bundle that hands
the robot its UI logins. The robot calls the dashboard itself, as a SPIFFE-authenticated
service account, so nothing here accepts an upload or a key: those are the existing storage
and ``/resource-broker`` routes.

**The logins are write-only.** Stored Fernet-encrypted under ``pov/<env>/ui_robot/<field>``
(same shape as the Gateway deploy key), never returned by any route, never in job metadata,
never in the signed envelope. They leave only through the sealed per-job channel.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..database import EphemeralState, Job, PovEnvironment, RemoteAgent
from ..utils.clock import utcnow
from . import (agent_service, agent_ui_robot_meta, bt_tenant_service, config_service,
               job_service, pov_gateway, service_accounts)

logger = logging.getLogger(__name__)


class UiRobotError(Exception):
    """A refusal carrying the remedy, not just the cause."""


# Binds a sealed bundle to this purpose (agent_sealing AAD): a bundle sealed for the robot
# cannot be opened as a Gateway key, or the reverse. Must match runners/agent/dashboard_agent/__init__.py.
SEAL_REF = "pov-ui-robot-bundle"

_KEY_FMT = "pov/ui_robot/{field}"          # where the POV page first stored it; still read
_SETTINGS_FMT = "pov_ui_robot_{field}"    # the Settings panel's keys (see PovUiRobotFeatureConfig)

# The robot signs in as ONE Pathfinder account, stored once by an administrator and shared by
# every POV: it is an administrator of the POV tenants, and the same login opens both
# Password Safe and PRA, which pick their tenant by hostname. A presenter never sees or enters
# it. The route that stores it accepts exactly these fields.
CREDENTIAL_FIELDS = ("robot_user", "robot_password", "robot_totp_secret")

# What each task cannot run without. The TOTP secret is optional: an account without MFA has none.
_DASHBOARD_URL_KEY = "pov_ui_robot_dashboard_url"


def robot_dashboard_url() -> str:
    """Where the robot calls the dashboard's API (installer upload, key staging); blank if unset."""
    return (config_service.get(_DASHBOARD_URL_KEY) or "").strip().rstrip("/")


_REQUIRED = {
    "installer": ("robot_user", "robot_password"),
    "integration": ("robot_user", "robot_password"),
    "brokers": ("robot_user", "robot_password"),
}


def _key(field: str) -> str:
    """Where a field lives now: ``pov_ui_robot_user`` etc., the Settings panel's config keys."""
    return _SETTINGS_FMT.format(field=field.removeprefix("robot_"))


def _legacy_key(field: str) -> str:
    return _KEY_FMT.format(field=field)


def _get(field: str) -> str:
    """The stored value, or what a secret reference resolves to. Falls back to the key the
    robot account was first stored under (written by the POV page before the Settings panel
    existed), so an account already stored keeps working."""
    return config_service.get(_key(field)) or config_service.get(_legacy_key(field)) or ""


def set_credentials(values: dict) -> list[str]:
    """Store the fields given. A key absent from ``values`` is left alone; a blank value
    clears it. Returns the fields that were written. Unknown keys are refused, not dropped."""
    unknown = sorted(set(values) - set(CREDENTIAL_FIELDS))
    if unknown:
        raise UiRobotError(f"unknown credential field(s): {', '.join(unknown)} "
                           f"(known: {', '.join(CREDENTIAL_FIELDS)})")
    written = []
    for field, value in values.items():
        config_service.set(_key(field), str(value or "").strip())
        config_service.delete(_legacy_key(field))   # one home, so a stale copy cannot outlive an edit
        written.append(field)
    return written


def credential_state() -> dict:
    """Which fields are stored, never their values."""
    return {f: bool(_get(f)) for f in CREDENTIAL_FIELDS}


def clear_credentials() -> None:
    """Remove the shared account. Never called on a POV's teardown: it is not the POV's."""
    for field in CREDENTIAL_FIELDS:
        try:
            config_service.delete(_key(field))
        except Exception:  # noqa: BLE001 — a key already gone is the goal
            logger.debug("no %s to clear", field)


def _ui_url(base_url: str) -> str:
    """The scheme and host of a tenant, with any API path an operator pasted stripped off."""
    raw = (base_url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = f"https://{raw}"
    parts = urlsplit(raw)
    return f"{parts.scheme}://{parts.netloc}" if parts.netloc else ""


def _tenant(db: Session, env: PovEnvironment, kind: str):
    tenant_id = env.ps_tenant_id if kind == "password_safe" else env.pra_tenant_id
    try:
        return bt_tenant_service.resolve(db, kind, tenant_id or None)
    except bt_tenant_service.BTTenantError as exc:
        label = "Password Safe" if kind == "password_safe" else "PRA"
        raise UiRobotError(f"this POV's {label} tenant could not be resolved: {exc}") from None


def wanted(db: Session, env: PovEnvironment) -> bool:
    """Whether this POV's control node should be granted the robot: it has a Password Safe
    tenant to drive. Decides the policy block and the image pull, nothing else."""
    try:
        bt_tenant_service.resolve(db, "password_safe", env.ps_tenant_id or None)
    except bt_tenant_service.BTTenantError:
        return False
    return True


def active_job(db: Session, env: PovEnvironment) -> Job | None:
    """The robot job for this POV that is queued or running now, if any.

    One at a time per POV: two robots logged into the same Password Safe account race on its
    session, and a second press is nearly always an impatient first one.
    """
    return active_jobs(db).get(env.id)


def active_jobs(db: Session) -> dict:
    """Every queued or running robot job, by POV environment id: one query for a whole
    list of POVs, so a page of them does not scan the job table once per row."""
    rows = (db.query(Job)
              .filter(Job.job_type == "agent_ui_robot",
                      Job.status.in_(job_service.ACTIVE_STATUSES))
              .order_by(Job.created_at).all())
    out: dict = {}
    for r in rows:
        env_id = (r.metadata_dict or {}).get("environment_id")
        if env_id and env_id not in out:
            out[env_id] = r
    return out


def _job_task(job: Job) -> str:
    return agent_ui_robot_meta.normalize(job.metadata_dict or {})["task"]


_UNSET = object()


def describe(db: Session, env: PovEnvironment, *, running=_UNSET) -> dict:
    """What the setup ladder needs to know about the robot. Never a value, only whether.

    ``*_block`` is the preflight's own refusal with its trailing "Nothing was queued." taken
    off, or "" when the task could be queued right now, so the page and the route can never
    disagree about whether a button works. ``ui_robot_task`` names the task the running
    job is doing, so a step can tell its own robot from the other one.

    A list of POVs passes ``running`` (its entry from one :func:`active_jobs` call, or
    None), so the page reads the job table once rather than once per row. The preflights
    still run per row: the list's setup line shows the step's Blocked reason.
    """
    out = {"ui_robot_wanted": wanted(db, env), "ui_robot_job_id": "", "ui_robot_task": "",
           "ui_robot_stored": credential_state(),
           "ui_robot_installer_block": "", "ui_robot_integration_block": ""}
    if not out["ui_robot_wanted"]:
        return out
    if running is _UNSET:
        running = active_job(db, env)
    out["ui_robot_job_id"] = running.id if running else ""
    out["ui_robot_task"] = _job_task(running) if running else ""
    for task in agent_ui_robot_meta.VALID_TASKS:
        try:
            preflight(db, env, task)
        except UiRobotError as exc:
            out[f"ui_robot_{task}_block"] = str(exc).replace(" Nothing was queued.", "")
    return out


def preflight(db: Session, env: PovEnvironment, task: str) -> RemoteAgent:
    """Everything checkable before a job row exists. Cheapest and most likely wrong first;
    every refusal ends "Nothing was queued." because a failed row renders only its error."""
    problem = agent_ui_robot_meta.check({"task": task})
    if problem or not task:
        raise UiRobotError(problem or "no UI robot task was named. Nothing was queued.")

    try:
        agent = pov_gateway.broker_agent(db, env)
    except pov_gateway.GatewayInstallError as exc:
        raise UiRobotError(f"{exc} Nothing was queued.") from None

    if not agent_service.supports_ui_robot(agent):
        raise UiRobotError(agent_service.ui_robot_upgrade_hint(agent))
    reported = agent.reported_job_types_list
    if reported and "agent_ui_robot" not in reported:
        raise UiRobotError(
            f"the control node's agent {agent.name!r} reports it may run "
            f"{', '.join(reported) or 'nothing'}; its policy.yaml predates the UI robot "
            f"grant. Press Rebuild control node on this POV to rewrite it. Nothing was queued.")
    if "agent_ui_robot" not in agent_service.allowed_job_types(agent):
        raise UiRobotError(
            f"this dashboard does not permit {agent.name!r} to run UI robot jobs. Widen "
            f"its allowed job types on the Agents page. Nothing was queued.")

    ps = _tenant(db, env, "password_safe")
    if not _ui_url(ps.base_url):
        raise UiRobotError(f"Password Safe tenant {ps.name!r} has no URL. Nothing was queued.")
    if task in ("installer", "integration", "brokers"):  # all sign in through the PRA tenant
        pra = _tenant(db, env, "pra")
        if not _ui_url(pra.base_url):
            raise UiRobotError(f"PRA tenant {pra.name!r} has no URL. Nothing was queued.")

    stored = credential_state()
    missing = [f for f in _REQUIRED[task] if not stored[f]]
    if missing:
        raise UiRobotError(
            f"the shared robot account has no stored value for: {', '.join(missing)}. An "
            f"administrator sets it once in Settings > POV UI robot account (a value or a "
            f"secret reference); it is write-only. Nothing was queued.")
    if task == "installer" and not robot_dashboard_url().lower().startswith(("http://", "https://")):
        raise UiRobotError(
            "the robot has no dashboard URL to upload the installer through. Set Settings > "
            "POV UI robot account > Dashboard URL for the robot to the address you open this "
            "dashboard at (not the agent host). Nothing was queued.")
    return agent


def queue(db: Session, env: PovEnvironment, *, task: str, created_by: str = "") -> Job:
    """Queue an ``agent_ui_robot`` job on this POV's control node agent.

    No local job wrapping it, for the reason ``pov_gateway.queue`` gives. ``environment_id``
    goes on the row, not in the envelope: it is how the bundle route derives which POV's
    logins this job may have.
    """
    agent = preflight(db, env, task)
    busy = UiRobotError("a UI robot task is already running on this POV; wait for it to "
                        "finish. Nothing was queued.")
    # Check-then-create is a race across gunicorn's two workers (a double click lands on
    # both), so the check runs under a claim: a primary-key insert only one request wins,
    # on SQLite and Postgres alike. It expires on its own if this process dies holding it.
    key = _CLAIM.format(env_id=env.id)
    if not _claim(db, key):
        raise busy
    try:
        if active_job(db, env):
            raise busy
        meta = agent_ui_robot_meta.ui_robot_meta(
            {"task": task}, description=f"UI robot ({task}) for POV {env.name}")
        meta["environment_id"] = env.id
        job = job_service.create_job(
            db, job_type="agent_ui_robot", created_by=created_by,
            workgroup=env.workgroup, agent_id=agent.id, metadata=meta)
    finally:
        _release(db, key)
    logger.info("POV %s: queued UI robot task %s on agent %s", env.id, task, agent.name)
    return job


_CLAIM = "vmcli:pov_ui_robot:queue:{env_id}"
_CLAIM_TTL = timedelta(seconds=60)


def _claim(db: Session, key: str) -> bool:
    """Take the queue claim for one POV; False when another request holds it."""
    now = utcnow()
    db.query(EphemeralState).filter(EphemeralState.key == key,
                                    EphemeralState.expires_at < now
                                    ).delete(synchronize_session=False)
    db.commit()
    db.add(EphemeralState(key=key, value="", expires_at=now + _CLAIM_TTL))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return False
    return True


def _release(db: Session, key: str) -> None:
    try:
        db.rollback()   # a failed create_job may have left the session mid-transaction
        db.query(EphemeralState).filter(EphemeralState.key == key
                                        ).delete(synchronize_session=False)
        db.commit()
    except Exception:  # noqa: BLE001 -- the claim expires by itself; never mask the job result
        logger.warning("could not release UI robot claim %s; it expires in %ss",
                       key, int(_CLAIM_TTL.total_seconds()))


# The robot calls the dashboard's API (installer upload, key staging) as this service account.
# Its SPIFFE identity is the control node's own, which the dashboard refuses to bind a client to
# (an agent's ID is reserved), so each job gets a client of its own with a short-lived secret.
ROBOT_SERVICE_ACCOUNT = "pov-ui-robot"   # prefix: one account per POV, "pov-ui-robot-<POV id prefix>"
# Only what the two calls need. `pov_own` (explicit form), not `pov`: it reaches only POVs the
# account owns, and ownership is the account's POV picker, which holds this one POV. Re-pinned on
# every job, so a hand edit cannot widen it. `storage` is not POV-scoped anywhere in the dashboard.
ROBOT_PERMISSIONS = {"storage": ["read", "write"], "pov_own": ["read", "write"]}
ROBOT_SECRET_LIFETIME = timedelta(hours=2)
_ROBOT_CLIENT_PREFIX = "POV UI robot job "


def robot_account_name(env: PovEnvironment) -> str:
    return f"{ROBOT_SERVICE_ACCOUNT}-{env.id[:8]}"


def mint_job_client(db: Session, job: Job, env: PovEnvironment) -> tuple[str, str]:
    """A fresh OAuth client for this job: ``(client_id, secret)``.

    The service account behind it belongs to this one POV: it holds ``pov_own`` and its POV
    picker names only ``env``, so every other POV answers it 404.

    The secret is shown once, here, and expires after ``ROBOT_SECRET_LIFETIME``. Clients whose
    secret has already expired are revoked first, so they do not pile up.
    """
    from ..database import OAuthClient, User

    name = robot_account_name(env)
    user = db.query(User).filter(User.username == name).first()
    if user is None:
        user = service_accounts.create_service_account(
            db, username=name, full_name=f"POV UI robot ({env.name})",
            permissions=dict(ROBOT_PERMISSIONS))
    else:
        problem = service_accounts.service_account_problem(user)
        if problem:
            raise UiRobotError(f"the robot's service account cannot be used: {problem} "
                               f"Nothing was queued.")
        user.permissions_dict = dict(ROBOT_PERMISSIONS)
    user.pov_env_ids_list = [env.id]
    now = utcnow()
    for old in (db.query(OAuthClient)
                .filter(OAuthClient.user_id == user.id, OAuthClient.is_active == True)  # noqa: E712
                .all()):
        if old.secret_expires_at is not None and old.secret_expires_at < now:
            old.is_active = False
    try:
        client, secret = service_accounts.create_client(
            db, user, name=f"{_ROBOT_CLIENT_PREFIX}{job.id}", secret_days=1,
            token_ttl_seconds=3600, created_by="pov_ui_robot")
    except service_accounts.ServiceAccountError as exc:
        raise UiRobotError(f"could not mint the robot's dashboard credential: {exc}") from exc
    client.secret_expires_at = now + ROBOT_SECRET_LIFETIME
    db.commit()
    return client.client_id, secret


def bundle_for_job(db: Session, job: Job, dashboard_url: str) -> tuple[dict, list[str]]:
    """The robot's logins and endpoints for ``job``, derived from the job row alone.

    Returns ``(bundle, scrub)``. The keys are the robot's own environment variable names, so
    the robot reads this file as it would its environment. ``scrub`` lists every secret so
    the agent redacts it from Live Output; the agent also holds them itself.
    """
    meta = job.metadata_dict or {}
    env_id = str(meta.get("environment_id") or "")
    if not env_id:
        raise UiRobotError("this job names no POV environment")
    env = db.query(PovEnvironment).filter(PovEnvironment.id == env_id).first()
    if env is None:
        raise UiRobotError("the POV environment this job belongs to is gone")
    task = agent_ui_robot_meta.normalize(meta)["task"]

    stored = {f: _get(f) for f in CREDENTIAL_FIELDS}
    missing = [f for f in _REQUIRED[task] if not stored[f]]
    if missing:
        raise UiRobotError(
            f"the shared robot account has no stored value for: {', '.join(missing)}.")

    ps = _tenant(db, env, "password_safe")
    bundle = {
        "ROBOT_TASK": task,
        # The installer task calls the dashboard's own API, which the agent host does not serve,
        # so it gets the configured UI/API address; the audience is only the fallback.
        "DASHBOARD_URL": (robot_dashboard_url() if task == "installer" else "")
                         or dashboard_url.rstrip("/"),
        "POV_ENV_ID": env.id,
        "PS_URL": _ui_url(ps.base_url),
    }
    pra = _tenant(db, env, "pra")
    if task == "installer":
        client_id, client_secret = mint_job_client(db, job, env)
        bundle.update({
            "DASHBOARD_CLIENT_ID": client_id,
            "DASHBOARD_CLIENT_SECRET": client_secret,
        })
        # Pathfinder signs in once; the session carries into Password Safe.
        bundle.update({
            "PRA_URL": _ui_url(pra.base_url),
            "PRA_USER": stored["robot_user"],
            "PRA_PASSWORD": stored["robot_password"],
            "PRA_TOTP_SECRET": stored["robot_totp_secret"],
        })
    if task == "brokers":
        # Read-only: the sign-in and the tenant address, nothing else. No dashboard client,
        # because nothing is uploaded or staged.
        bundle.update({
            "PRA_URL": _ui_url(pra.base_url),
            "PRA_USER": stored["robot_user"],
            "PRA_PASSWORD": stored["robot_password"],
            "PRA_TOTP_SECRET": stored["robot_totp_secret"],
        })
    if task == "integration":
        bundle.update({
            "PRA_URL": _ui_url(pra.base_url),
            "PRA_USER": stored["robot_user"],
            "PRA_PASSWORD": stored["robot_password"],
            "PRA_TOTP_SECRET": stored["robot_totp_secret"],
            # No Password Safe credential travels. The robot makes its own (the registrations
            # playwright-app / playwright-key and the Application User) and reads PRA's
            # addresses from Password Safe's audit trail. The Application User is added to the
            # group that grants authorization, which is named after the tenant.
            "PS_GROUP": ps.name,
        })
    scrub = [v for k, v in stored.items()
             if v and ("password" in k or "totp" in k or "secret" in k)]
    if bundle.get("DASHBOARD_CLIENT_SECRET"):
        scrub.append(bundle["DASHBOARD_CLIENT_SECRET"])
    return bundle, scrub
