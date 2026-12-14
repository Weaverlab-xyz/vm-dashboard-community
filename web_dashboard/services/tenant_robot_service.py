"""The tenant robot: onboard a customer's BeyondTrust tenant without an SE building it by hand.

Registering a tenant on the POV Tenants tab needs credentials that are made in two consoles: a
PRA API account, and in Password Safe a group, an API registration and an Application User. This
launches ONE single-purpose browser container that makes them, and deletes it when it exits.

**On demand, not standing.** The container is an Azure Container Instances group created when
the button is pressed and deleted in the run's ``finally``. It does not poll, hold a session, or
sit idle between runs, so there is no host to keep up and nothing to bring down. A group a killed
worker left behind is found by its ``Purpose=tenant-robot`` tag and deleted before the next run.

**Why not the UI robot.** ``services/pov_ui_robot`` runs on a POV's control node; a tenant has no
POV yet, and nothing there is a tenant's to touch. This image (``runners/ui-robot/Dockerfile.tenant``)
cannot upload to storage, reach a POV, or call any dashboard route but one.

**How the credentials come back.** The robot makes two OAuth credentials and cannot be asked to
print them (the dashboard reads this container's log into the job). It POSTs them ONCE, to the
agent host, with a single-use token:

  * the token is 256 random bits, stored only as a hash, valid 30 minutes, and bound to the job
    and to the name and URLs the dashboard froze when the job was queued;
  * it is burnt BEFORE anything else happens, so a failed or replayed call spends it;
  * the robot cannot choose the tenant's name or URL, only supply the two credentials;
  * it is revoked when the job ends, redeemed or not.

ACI has no platform identity to attest (ECS and Cloud Run do, see ``runner_credential``), so the
token's secrecy is what protects the route. It travels to the container as an ACI secure
environment variable, which the portal and the ARM response hide.

First slice: Azure only. ``runner_problem`` says so rather than guessing on another cloud.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import secrets
from datetime import timedelta

from sqlalchemy.orm import Session

from ..config import settings
from ..database import BeyondTrustTenant, EphemeralState, Job
from ..utils.clock import utcnow
from . import (bt_tenant_service, bt_tenant_verify, config_service, job_service,
               pov_ui_robot, runner_credential)

logger = logging.getLogger(__name__)

JOB_TYPE = "tenant_robot"
RESULT_ROUTE = "/api/agent/tenant-robot/result"
TOKEN_TTL = timedelta(minutes=30)
MAX_ADMIT_IPS = 10

_TOKEN_KEY = "vmcli:tenant_robot:token:{digest}"
_CLAIM_KEY = "vmcli:tenant_robot:queue"

_IMAGE_KEY = "tenant_robot_image"
_IPS_KEY = "pov_ui_robot_egress_ips"


class TenantRobotError(Exception):
    """A refusal carrying the remedy, not just the cause. Ends 'Nothing was queued.' when raised
    by the preflight, because a failed row renders only its error."""


class TokenRefused(TenantRobotError):
    """The single-use token was unknown, expired, spent, or for a job that is not running. A 403
    at the route: nothing in the request is acted on."""


def _cfg(key: str, fallback: str = "") -> str:
    return str(config_service.get(key) or getattr(settings, key, fallback) or "").strip()


# ── what the form may ask for ────────────────────────────────────────────────

def configured_ips() -> list:
    """The addresses Settings names for the registration to admit; ``[]`` when blank.

    Strictly addresses: a hostname or a CIDR would be a different grant than the one the Settings
    text promises, and a typo here is a typo in an allow-list.
    """
    out = []
    for part in _cfg(_IPS_KEY).replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            addr = ipaddress.ip_address(part)
        except ValueError:
            raise TenantRobotError(
                f"{part!r} in Settings > POV UI robot account is not an IP address. "
                f"Nothing was queued.") from None
        if addr.version != 4:
            raise TenantRobotError(
                f"{part!r} in Settings > POV UI robot account is not an IPv4 address. "
                f"Nothing was queued.")
        if part not in out:
            out.append(part)
    if len(out) > MAX_ADMIT_IPS:
        raise TenantRobotError(
            f"Settings > POV UI robot account lists {len(out)} addresses to admit; the robot "
            f"will not admit more than {MAX_ADMIT_IPS}. Nothing was queued.")
    return out


def runner_problem() -> str:
    """Why a tenant robot cannot be launched now, or ''. Checked before a job row exists."""
    if not _cfg("azure_resource_group"):
        return ("the tenant robot runs as an Azure container and this dashboard has no Azure "
                "resource group set (Settings > Azure); other clouds are not supported yet")
    if not runner_credential.audience():
        return ("the agent URL is not pinned (Settings > Remote Agents): the robot returns the "
                "new credentials to the dashboard there")
    return ""


def preflight(db: Session, *, name: str, ps_url: str, pra_url: str) -> dict:
    """Everything checkable before a job row exists, cheapest and most likely wrong first.
    Returns the normalised request. Every refusal ends 'Nothing was queued.'"""
    name = (name or "").strip().lower()
    if not bt_tenant_service._NAME_RE.match(name):
        raise TenantRobotError(
            "the name must be 2-63 characters of lowercase letters, digits and hyphens, "
            "starting with a letter or digit; it is a label, not a company name. "
            "Nothing was queued.")
    ps = pov_ui_robot._ui_url(ps_url)
    pra = pov_ui_robot._ui_url(pra_url)
    if not ps:
        raise TenantRobotError("the Password Safe URL is missing. Nothing was queued.")
    if not pra:
        raise TenantRobotError("the PRA URL is missing. Nothing was queued.")
    taken = [bt_tenant_service.LABELS[r.kind] for r in
             db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name,
                                                BeyondTrustTenant.kind.in_(("pra", "password_safe"))).all()]
    if taken:
        raise TenantRobotError(
            f"a {' and a '.join(taken)} tenant named {name!r} is already registered. Choose "
            f"another name, or edit that tenant instead. Nothing was queued.")
    stored = pov_ui_robot.credential_state()
    missing = [f for f in ("robot_user", "robot_password") if not stored[f]]
    if missing:
        raise TenantRobotError(
            f"the shared robot account has no stored value for: {', '.join(missing)}. An "
            f"administrator sets it once in Settings > POV UI robot account. "
            f"Nothing was queued.")
    problem = runner_problem()
    if problem:
        raise TenantRobotError(f"{problem}. Nothing was queued.")
    configured_ips()   # a malformed list refuses here, not after a container has started
    return {"name": name, "ps_url": ps, "pra_url": pra}


def describe(db: Session) -> dict:
    """For the Tenants tab: whether the button works, and if not why. No value, only whether."""
    try:
        preflight(db, name="check-only", ps_url="https://x.invalid", pra_url="https://x.invalid")
        return {"available": True, "block": ""}
    except TenantRobotError as exc:
        return {"available": False,
                "block": str(exc).replace(" Nothing was queued.", "")}


# ── queueing ─────────────────────────────────────────────────────────────────

def active_job(db: Session) -> Job | None:
    return (db.query(Job).filter(Job.job_type == JOB_TYPE,
                                 Job.status.in_(job_service.ACTIVE_STATUSES))
            .order_by(Job.created_at).first())


def queue(db: Session, *, name: str, ps_url: str, pra_url: str, created_by: str = "") -> Job:
    """Queue one tenant robot run. One at a time for the whole dashboard: every run signs in as
    the same shared Pathfinder account, and two sessions of one account race each other."""
    req = preflight(db, name=name, ps_url=ps_url, pra_url=pra_url)
    busy = TenantRobotError("a tenant robot is already running; wait for it to finish. "
                            "Nothing was queued.")
    # A check-then-create across gunicorn's two workers is a race (a double click lands on
    # both), so it runs under a claim row only one request can insert.
    if not pov_ui_robot._claim(db, _CLAIM_KEY):
        raise busy
    try:
        if active_job(db):
            raise busy
        job = job_service.create_job(
            db, job_type=JOB_TYPE, created_by=created_by,
            # Names and URLs only: this is the job's metadata, which is shown and stored. No
            # credential is ever put here.
            metadata={"description": f"Onboard tenant {req['name']} with the tenant robot",
                      "tenant_name": req["name"], "ps_url": req["ps_url"],
                      "pra_url": req["pra_url"]})
    finally:
        pov_ui_robot._release(db, _CLAIM_KEY)
    logger.info("tenant robot: queued onboarding of %s", req["name"])
    return job


# ── the single-use token ─────────────────────────────────────────────────────

def _digest(token: str) -> str:
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def issue_token(db: Session, *, job_id: str, name: str, ps_url: str, pra_url: str) -> str:
    """A fresh token bound to this job and to the name and URLs the robot may register."""
    now = utcnow()
    # Opportunistic: a run that crashed before its own revoke left an expired row.
    db.query(EphemeralState).filter(EphemeralState.key.like("vmcli:tenant_robot:token:%"),
                                    EphemeralState.expires_at < now
                                    ).delete(synchronize_session=False)
    token = secrets.token_urlsafe(32)
    db.add(EphemeralState(
        key=_TOKEN_KEY.format(digest=_digest(token)),
        value=json.dumps({"job_id": job_id, "name": name, "ps_url": ps_url, "pra_url": pra_url}),
        expires_at=now + TOKEN_TTL))
    db.commit()
    return token


def revoke_token(db: Session, token: str) -> None:
    try:
        db.rollback()
        db.query(EphemeralState).filter(
            EphemeralState.key == _TOKEN_KEY.format(digest=_digest(token))
        ).delete(synchronize_session=False)
        db.commit()
    except Exception:  # noqa: BLE001 -- it expires by itself; never mask the job result
        logger.warning("tenant robot: could not revoke a token; it expires in %s minutes",
                       int(TOKEN_TTL.total_seconds() // 60))


def redeem_token(db: Session, token: str) -> dict:
    """Burn the token and return what it was bound to, or refuse.

    The delete is the claim: only the request whose DELETE removes the row proceeds, so two
    racing callers cannot both succeed, and a call that goes on to fail still spent it.
    """
    key = _TOKEN_KEY.format(digest=_digest(token))
    now = utcnow()
    row = db.query(EphemeralState).filter(EphemeralState.key == key,
                                          EphemeralState.expires_at >= now).first()
    if row is None:
        raise TokenRefused("this tenant robot token is unknown, expired or already used")
    bound = json.loads(row.value or "{}")
    removed = db.query(EphemeralState).filter(EphemeralState.key == key
                                              ).delete(synchronize_session=False)
    db.commit()
    if removed != 1:
        raise TokenRefused("this tenant robot token is unknown, expired or already used")
    job = db.query(Job).filter(Job.id == bound.get("job_id")).first()
    if job is None or job.job_type != JOB_TYPE or job.status != "running":
        raise TokenRefused("the tenant robot job this token belongs to is not running")
    return bound


# ── the result the robot posts ───────────────────────────────────────────────

async def register_result(db: Session, *, token: str, pra: dict, ps: dict) -> str:
    """Create the PRA and Password Safe tenants from the credentials the robot made.

    The name, URLs and run-as user come from the token's binding, never the request. Returns the
    sentence for the robot's log: it names the tenant and each check's outcome and never a
    credential. A failed Verify does not undo the registration: a Password Safe Application User
    can take a minute or more to authorise.
    """
    bound = redeem_token(db, token)
    name = bound["name"]
    for label, creds in (("PRA", pra), ("Password Safe", ps)):
        if not (str((creds or {}).get("client_id") or "").strip()
                and str((creds or {}).get("client_secret") or "").strip()):
            raise TenantRobotError(f"the robot sent no {label} client id and secret")
    made = []
    try:
        for kind, url, creds, options in (
                ("pra", bound["pra_url"], pra, {}),
                ("password_safe", bound["ps_url"], ps, {"api_account_name": name})):
            row = bt_tenant_service.create(
                db, kind=kind, name=name, base_url=url,
                client_id=str(creds["client_id"]).strip(),
                secret=str(creds["client_secret"]).strip(),
                options=options, created_by="tenant_robot")
            made.append(row["id"])
    except bt_tenant_service.BTTenantError:
        # Both or neither: a half-registered customer is worse than none.
        for tenant_id in made:
            try:
                bt_tenant_service.delete(db, tenant_id)
            except bt_tenant_service.BTTenantError:
                logger.warning("tenant robot: could not roll back tenant %s", tenant_id)
        raise
    notes = []
    for tenant_id in made:
        tenant = bt_tenant_service.resolve_by_id(db, tenant_id)
        try:
            ok, detail = await bt_tenant_verify.verify(tenant)
        except Exception as exc:  # noqa: BLE001 -- recorded, never echoed
            logger.warning("tenant robot: verify raised for %s", tenant_id, exc_info=True)
            ok, detail = False, f"the check failed unexpectedly ({type(exc).__name__})"
        bt_tenant_service.record_result(db, tenant_id, error="" if ok else detail)
        notes.append(f"{tenant.label}: {'checked ok' if ok else 'not yet verified (' + detail + ')'}")
    return f"Registered {name!r}. " + "; ".join(notes)


# ── the job ──────────────────────────────────────────────────────────────────

def _scrub(text: str, secrets_: list) -> str:
    for value in secrets_:
        if value and len(value) >= 4:
            text = text.replace(value, "••••")
    return text


def _failure(output: str, exit_code: int) -> str:
    """The job's error_message, the only field the Jobs page renders for a failed row."""
    lines = [ln.strip() for ln in (output or "").splitlines() if ln.strip()]
    tail = "\n".join(lines[-6:])
    head = f"The tenant robot exited with code {exit_code}."
    return f"{head}\n{tail}" if tail else head


async def _admit_ips() -> list:
    ips = configured_ips()
    if ips:
        return ips
    from . import managed_node_service
    detected = await managed_node_service.detect_egress_ip("tenant robot")
    if not detected:
        raise TenantRobotError(
            "the dashboard's own outbound address could not be detected. Set the addresses to "
            "admit in Settings > POV UI robot account.")
    return [detected]


async def run(db: Session, *, job_id: str, meta: dict) -> None:
    """Job handler: launch the container, wait for it, delete it, and report."""
    from . import azure_service
    job_service.set_running(db, job_id)
    token = ""
    held: list = []
    try:
        name = str((meta or {}).get("tenant_name") or "")
        # Re-checked: the world can change between the click and the claim.
        req = preflight(db, name=name, ps_url=str((meta or {}).get("ps_url") or ""),
                        pra_url=str((meta or {}).get("pra_url") or ""))
        stored = {f: pov_ui_robot._get(f) for f in pov_ui_robot.CREDENTIAL_FIELDS}
        held = [v for v in stored.values() if v]
        ips = await _admit_ips()
        token = issue_token(db, job_id=job_id, name=req["name"], ps_url=req["ps_url"],
                            pra_url=req["pra_url"])
        held.append(token)
        secure_env = {"PRA_USER": stored["robot_user"], "PRA_PASSWORD": stored["robot_password"],
                      "RESULT_TOKEN": token}
        if stored["robot_totp_secret"]:
            secure_env["PRA_TOTP_SECRET"] = stored["robot_totp_secret"]
        plain_env = {"PRA_URL": req["pra_url"], "TENANT_NAME": req["name"],
                     "ADMIT_IPS": ",".join(ips),
                     "RESULT_URL": f"{runner_credential.audience()}{RESULT_ROUTE}"}
        rg = _cfg("azure_resource_group")
        job_service.update_progress(
            db, job_id, 10,
            "Starting the tenant robot: an Azure container that is deleted when it finishes…")
        # A group a killed worker left behind, before this one adds to the bill.
        await azure_service.sweep_tenant_robot_groups(rg)
        exit_code, output = await azure_service.run_aci_tenant_robot_task(
            rg=rg, location=_cfg("azure_location") or "centralus",
            image=_cfg(_IMAGE_KEY) or "chrweav/tenant-robot:latest",
            secure_env=secure_env, plain_env=plain_env, job_id=job_id,
            acr_server=_cfg("ansible_aci_acr_server"),
            acr_username=_cfg("ansible_aci_acr_username"),
            acr_password=_cfg("ansible_aci_acr_password"))
        output = _scrub(output or "", held)
        job_service.append_job_logs(db, job_id, output.splitlines())
        if exit_code != 0:
            job_service.set_failed(db, job_id, _failure(output, exit_code))
            return
        made = {r.kind for r in db.query(BeyondTrustTenant).filter(
            BeyondTrustTenant.name == req["name"]).all()}
        if not {"pra", "password_safe"} <= made:
            job_service.set_failed(
                db, job_id,
                "The robot finished but the dashboard has no registration for "
                f"{req['name']!r}: its result was not accepted. See Live Output.")
            return
        job_service.set_completed(db, job_id, {
            "tenant_name": req["name"],
            "summary": f"Registered {req['name']} (PRA and Password Safe). Verify each on the "
                       f"Tenants tab."})
    except Exception as exc:  # noqa: BLE001 -- surfaced on the job, not raised at the runner
        logger.exception("tenant_robot job %s failed", job_id)
        job_service.set_failed(db, job_id, _scrub(str(exc), held))
    finally:
        if token:
            revoke_token(db, token)
