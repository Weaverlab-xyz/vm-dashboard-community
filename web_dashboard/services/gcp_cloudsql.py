"""Cloud SQL control-plane calls and the regional Secret Manager writes they rely on.

The decommission safety net (`sweep_orphan_sql_instance`), the wait for a new instance to reach
RUNNABLE (`wait_sql_instance_runnable`), the credential-rotation prerequisites, the Cloud SQL user
calls (create, delete, list), control-plane SQL through the Data API (`execute_cloudsql_sql`), and
the regional Secret Manager write and delete used for rotated passwords. Moved out of
gcp_service.py, which re-exports every name here, so `gcp_service.create_cloudsql_user`,
`gcp_service.write_regional_secret` and the rest (what clouddb_fa_sql, clouddb_provision,
clouddb_power, clouddb_teardown, cloud_database_service and ps_resource_service call) resolve as
before.

Nothing else in gcp_service.py calls anything here, so every caller is in another module and
reaches these through gcp_service at call time; that is why a test that replaces
`gcp_service.execute_cloudsql_sql` still takes effect.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(`_authed_session`, `_to_thread`, GCPError, the logger) is looked up as `_az.NAME` AT CALL TIME,
never bound with `from .gcp_service import NAME`. Tests patch those helpers on gcp_service; a name
bound at import time here would keep pointing at the real one and the patch would silently stop
reaching this code. `_az` is bound at the bottom of the file so that either module can be imported
first."""

import time
from typing import Optional


# ── Cloud SQL orphan sweep (decommission safety net) ──────────────────────────
#
# The google provider drops a Cloud SQL instance from Terraform state when the
# create *operation-wait* errors — it calls d.SetId("") — even though GCP finishes
# creating the instance asynchronously. A mid-create `terraform apply` failure
# (e.g. a transient poll error) therefore leaves a RUNNABLE, billable instance that
# the follow-up `terraform destroy` (running against the now-empty state) silently
# no-ops over, orphaning a database the dashboard believes it decommissioned.
# cloud_database_service calls this after destroy as a direct-API safety net: it
# deletes the instance by its deterministic name, but ONLY when it carries our
# `clouddb-id` label, so a name collision or a manually-created instance is never
# touched. (The AWS/Azure providers taint the resource in state on the same error,
# so their destroy already reclaims it — only GCP needs this.)

_SQLADMIN_BASE = "https://sqladmin.googleapis.com/sql/v1beta4"


def _sweep_orphan_sql_instance_sync(
    project: str, name: str, clouddb_id: str,
    *, ready_timeout_s: int = 300, delete_timeout_s: int = 300,
) -> str:
    """Delete Cloud SQL instance ``name`` in ``project`` iff it exists AND is labeled
    ``clouddb-id=<clouddb_id>``. An instance still mid-create (``PENDING_CREATE``)
    rejects deletion, so wait (bounded by ``ready_timeout_s``) for it to leave that
    state first. Returns ``"not-found"`` (nothing to reclaim — the normal path after
    a clean destroy), ``"skipped-unlabeled"`` (an instance by this name exists but
    isn't ours), or ``"deleted"``. Raises :class:`GCPError` on a real delete failure
    so the caller can surface the orphan rather than hide it. Synchronous; callers
    wrap in ``_to_thread``."""
    s = _az._authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{name}"

    r = s.get(inst_url)
    if r.status_code == 404:
        return "not-found"
    r.raise_for_status()
    body = r.json()
    labels = (body.get("settings") or {}).get("userLabels") or {}
    if labels.get("clouddb-id") != clouddb_id:
        _az.logger.info("gcp sql sweep: %s exists but clouddb-id %r != %r — leaving it",
                    name, labels.get("clouddb-id"), clouddb_id)
        return "skipped-unlabeled"

    # A create still in flight can't be deleted; wait (bounded) for it to settle.
    deadline = time.monotonic() + ready_timeout_s
    state = body.get("state")
    while state in ("PENDING_CREATE", "SQL_INSTANCE_STATE_UNSPECIFIED", "MAINTENANCE") \
            and time.monotonic() < deadline:
        time.sleep(10)
        r = s.get(inst_url)
        if r.status_code == 404:
            return "not-found"
        r.raise_for_status()
        state = r.json().get("state")

    d = s.delete(inst_url)
    if d.status_code == 404:
        return "not-found"
    if not d.ok:
        raise _az.GCPError(f"delete {name} failed: HTTP {d.status_code} {d.text[:300]}")

    # Poll the delete operation to DONE for a definitive result. A slow delete that
    # hasn't finished by delete_timeout_s is still counted as swept (it was accepted);
    # only an explicit operation error is treated as a failure.
    op_name = (d.json() or {}).get("name")
    if op_name:
        op_url = f"{_SQLADMIN_BASE}/projects/{project}/operations/{op_name}"
        op_deadline = time.monotonic() + delete_timeout_s
        while time.monotonic() < op_deadline:
            po = s.get(op_url)
            po.raise_for_status()
            oj = po.json()
            if oj.get("status") == "DONE":
                errs = (oj.get("error") or {}).get("errors")
                if errs:
                    raise _az.GCPError(f"delete {name} operation error: {errs}")
                break
            time.sleep(5)
    _az.logger.info("gcp sql sweep: deleted orphaned instance %s (project=%s)", name, project)
    return "deleted"


async def sweep_orphan_sql_instance(project: str, name: str, clouddb_id: str) -> str:
    """Async wrapper for :func:`_sweep_orphan_sql_instance_sync`."""
    return await _az._to_thread(
        _sweep_orphan_sql_instance_sync, project, name, clouddb_id)


def _wait_sql_instance_runnable_sync(
    project: str, name: str, clouddb_id: str, *, ready_timeout_s: int = 900,
) -> Optional[dict]:
    """Return the Cloud SQL instance body once it is ``RUNNABLE`` and labeled
    ``clouddb-id=<clouddb_id>``; ``None`` if no such instance exists, it isn't ours,
    it lands in a terminal non-runnable state (e.g. ``FAILED``), or it doesn't settle
    within ``ready_timeout_s``.

    This is the read-side companion to :func:`_sweep_orphan_sql_instance_sync`: the
    google provider drops a mid-create Cloud SQL instance from Terraform state when
    the create operation-wait errors (``d.SetId("")``) even though GCP finishes the
    create. The provisioner uses this to detect that the instance came up anyway so
    it can ``terraform import`` it back rather than orphan it. The label guard means
    we never adopt an instance we didn't create. Synchronous; callers wrap in
    ``_to_thread``."""
    s = _az._authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{name}"
    deadline = time.monotonic() + ready_timeout_s
    while True:
        r = s.get(inst_url)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        body = r.json()
        labels = (body.get("settings") or {}).get("userLabels") or {}
        if labels.get("clouddb-id") != clouddb_id:
            _az.logger.info("gcp sql reclaim: %s exists but clouddb-id %r != %r — not ours",
                        name, labels.get("clouddb-id"), clouddb_id)
            return None
        state = body.get("state")
        if state == "RUNNABLE":
            return body
        if state in ("PENDING_CREATE", "SQL_INSTANCE_STATE_UNSPECIFIED", "MAINTENANCE"):
            if time.monotonic() >= deadline:
                _az.logger.warning("gcp sql reclaim: %s still %s after %ss — giving up",
                               name, state, ready_timeout_s)
                return None
            time.sleep(10)
            continue
        # Terminal non-runnable (FAILED, SUSPENDED, PENDING_DELETE, …) — not reclaimable.
        _az.logger.warning("gcp sql reclaim: %s in non-runnable state %s — not reclaiming",
                       name, state)
        return None


async def wait_sql_instance_runnable(project: str, name: str, clouddb_id: str) -> Optional[dict]:
    """Async wrapper for :func:`_wait_sql_instance_runnable_sync`."""
    return await _az._to_thread(
        _wait_sql_instance_runnable_sync, project, name, clouddb_id)

# ── Cloud SQL rotation prerequisites + control-plane SQL ──────────────────────
#
# The GCP Cloud SQL Password Safe plugins reach a PRIVATE-IP instance through Google's
# control plane rather than a jump host, so onboarding one needs no network path at all
# — which is why the dashboard does its own onboarding work the same way. Everything
# below rides the _authed_session() + _SQLADMIN_BASE pair already used above; note that
# ``sql/v1beta4`` serves the Admin API (instances.patch, users.*) AND the Data API
# (instances.executeSql), so one base covers both.

# The Data API is off by default PER INSTANCE. gcloud spells this ``--data-api-access``;
# the REST spelling is kept here as a constant so a Google rename is a one-line fix
# rather than a hunt, and _ensure_cloudsql_rotation_prereqs_sync reports the equivalent
# gcloud command when the field is rejected.
_SQL_DATA_API_FIELD = "dataApiAccess"
_SQL_DATA_API_ON = "ALLOW_DATA_API"
# The IAM-database-authentication flag is spelled DIFFERENTLY per engine: PostgreSQL
# uses the dotted `cloudsql.iam_authentication`, MySQL the underscored
# `cloudsql_iam_authentication`. Sending the wrong one is not a soft failure — Cloud SQL
# answers `404 invalidFlagName` and rejects the whole patch (or create). SQL Server has
# no IAM database auth at all, which is why callers pass iam_auth=False for it.
_SQL_IAM_AUTH_FLAG = "cloudsql.iam_authentication"
_SQL_IAM_AUTH_FLAG_MYSQL = "cloudsql_iam_authentication"


def _sql_iam_auth_flag(database_version: str) -> str:
    """Flag name that turns IAM database authentication on for ``database_version``
    (the Cloud SQL ``databaseVersion`` string, e.g. ``MYSQL_8_4``, ``POSTGRES_16``)."""
    return (_SQL_IAM_AUTH_FLAG_MYSQL
            if str(database_version or "").upper().startswith("MYSQL")
            else _SQL_IAM_AUTH_FLAG)


def _sql_wait_operation(session, project: str, op_name: str, *, timeout_s: int,
                        what: str) -> None:
    """Poll a Cloud SQL long-running Operation to DONE and raise on its error
    collection. An operation that has not finished by ``timeout_s`` raises too --
    unlike the orphan sweep, every caller here needs the change to have actually
    landed before the next step runs."""
    if not op_name:
        return
    op_url = f"{_SQLADMIN_BASE}/projects/{project}/operations/{op_name}"
    deadline = time.monotonic() + timeout_s
    while True:
        r = session.get(op_url)
        r.raise_for_status()
        body = r.json()
        if body.get("status") == "DONE":
            errs = (body.get("error") or {}).get("errors")
            if errs:
                raise _az.GCPError(f"{what} operation error: {errs}")
            return
        if time.monotonic() >= deadline:
            raise _az.GCPError(f"{what} did not finish within {timeout_s}s "
                           f"(operation {op_name} still {body.get('status')})")
        time.sleep(5)


def _ensure_cloudsql_rotation_prereqs_sync(
    project: str, instance: str, *, iam_auth: bool = True, timeout_s: int = 600,
) -> dict:
    """Idempotently enable, on Cloud SQL instance ``instance``, the two things the
    Password Safe ``data-api`` plugins need: the **Cloud SQL Data API** (off by default
    per instance) and, for PostgreSQL/MySQL, the IAM-database-authentication flag —
    whose name is engine-dependent, so it is read off the instance's ``databaseVersion``
    rather than hard-coded (see :func:`_sql_iam_auth_flag`).

    Reads first and patches only what is missing, so a re-provision or a repeated
    registration is a no-op rather than a restart. Returns
    ``{"data_api": bool, "iam_auth": bool, "patched": bool}`` describing the state
    afterwards. Synchronous; callers wrap in ``_to_thread``.

    **databaseFlags is a REPLACE list, not a merge** -- patching it with only our flag
    would silently drop every other flag on the instance, so the existing list is read
    and merged. (Same trap as ``routers.patch`` replacing a Cloud NAT's nats list.)"""
    s = _az._authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}"
    r = s.get(inst_url)
    if r.status_code == 404:
        raise _az.GCPError(f"Cloud SQL instance {instance!r} not found in project {project!r}")
    r.raise_for_status()
    inst_body = r.json() or {}
    settings_body = inst_body.get("settings") or {}
    iam_flag = _sql_iam_auth_flag(inst_body.get("databaseVersion"))

    want_data_api = str(settings_body.get(_SQL_DATA_API_FIELD) or "") != _SQL_DATA_API_ON
    flags = list(settings_body.get("databaseFlags") or [])
    have_iam = any(str(f.get("name")) == iam_flag
                   and str(f.get("value")).lower() == "on" for f in flags)
    want_iam = bool(iam_auth) and not have_iam

    if not want_data_api and not want_iam:
        return {"data_api": True, "iam_auth": bool(iam_auth), "patched": False}

    patch: dict = {"settings": {}}
    if want_data_api:
        patch["settings"][_SQL_DATA_API_FIELD] = _SQL_DATA_API_ON
    if want_iam:
        merged = [f for f in flags if str(f.get("name")) != iam_flag]
        merged.append({"name": iam_flag, "value": "on"})
        patch["settings"]["databaseFlags"] = merged

    pr = s.patch(inst_url, json=patch)
    if not pr.ok:
        detail = (pr.text or "")[:400]
        if want_data_api and _SQL_DATA_API_FIELD.lower() in detail.lower():
            raise _az.GCPError(
                f"enabling the Cloud SQL Data API on {instance} was rejected "
                f"(HTTP {pr.status_code}): {detail}. If the REST field has been renamed, "
                f"run it by hand: gcloud sql instances patch {instance} "
                f"--project={project} --data-api-access={_SQL_DATA_API_ON}")
        raise _az.GCPError(f"patch {instance} failed: HTTP {pr.status_code} {detail}")
    _sql_wait_operation(s, project, (pr.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"patch {instance}")
    _az.logger.info("gcp sql prereqs: %s data_api_patched=%s iam_auth_patched=%s (project=%s)",
                instance, want_data_api, want_iam, project)
    return {"data_api": True, "iam_auth": bool(iam_auth), "patched": True}


async def ensure_cloudsql_rotation_prereqs(project: str, instance: str,
                                           *, iam_auth: bool = True) -> dict:
    """Async wrapper for :func:`_ensure_cloudsql_rotation_prereqs_sync`."""
    return await _az._to_thread(_ensure_cloudsql_rotation_prereqs_sync, project, instance,
                            iam_auth=iam_auth)


def _create_cloudsql_user_sync(
    project: str, instance: str, name: str, *, password: str = "",
    iam_service_account: bool = False, host: str = "", timeout_s: int = 300,
) -> None:
    """Create a Cloud SQL user via ``users.insert`` -- **no database connection**, so
    this works against a private-IP instance from anywhere with control-plane access.
    This is what replaces the AWS SSM / Azure Run Command jump-host hop for GCP.

    ``iam_service_account=True`` registers an IAM principal (no password); otherwise a
    built-in user with ``password``. An existing user of the same name is never a
    failure, so a retried job converges rather than dying: an IAM principal is left
    alone (it carries no credential), and a password user is UPDATED to ``password``.
    Updating matters — the caller mints a fresh password per run and hands it to
    Password Safe as the seed, so leaving the old one in place would seed a credential
    that authenticates to nothing. Synchronous; callers wrap in ``_to_thread``."""
    s = _az._authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    body: dict = {"name": name}
    if host:
        body["host"] = host
    if iam_service_account:
        body["type"] = "CLOUD_IAM_SERVICE_ACCOUNT"
    else:
        body["password"] = password
    r = s.post(url, json=body)
    if r.status_code == 409 or (not r.ok and "already exists" in (r.text or "").lower()):
        if iam_service_account or not password:
            _az.logger.info("gcp sql user %s already exists on %s -- leaving it", name, instance)
            return
        params = {"name": name}
        if host:
            params["host"] = host
        u = s.put(url, params=params, json=body)
        if not u.ok:
            raise _az.GCPError(f"user {name!r} already exists on {instance} and resetting its "
                           f"password failed: HTTP {u.status_code} {(u.text or '')[:300]}")
        _sql_wait_operation(s, project, (u.json() or {}).get("name"),
                            timeout_s=timeout_s, what=f"update user {name!r} on {instance}")
        _az.logger.info("gcp sql user %s already exists on %s -- reset its password to this "
                    "run's credential", name, instance)
        return
    if not r.ok:
        raise _az.GCPError(f"create user {name!r} on {instance} failed: "
                       f"HTTP {r.status_code} {(r.text or '')[:300]}")
    _sql_wait_operation(s, project, (r.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"create user {name!r} on {instance}")


async def create_cloudsql_user(project: str, instance: str, name: str, *,
                               password: str = "", iam_service_account: bool = False,
                               host: str = "") -> None:
    """Async wrapper for :func:`_create_cloudsql_user_sync`."""
    return await _az._to_thread(_create_cloudsql_user_sync, project, instance, name,
                            password=password, iam_service_account=iam_service_account,
                            host=host)


def _delete_cloudsql_user_sync(project: str, instance: str, name: str, *,
                               host: str = "", timeout_s: int = 300) -> bool:
    """Delete a Cloud SQL user via ``users.delete``. Returns False when the user (or the
    instance) is already gone, so decommission is idempotent. Synchronous."""
    s = _az._authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    params = {"name": name}
    if host:
        params["host"] = host
    r = s.delete(url, params=params)
    if r.status_code == 404:
        return False
    if not r.ok:
        raise _az.GCPError(f"delete user {name!r} on {instance} failed: "
                       f"HTTP {r.status_code} {(r.text or '')[:300]}")
    _sql_wait_operation(s, project, (r.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"delete user {name!r} on {instance}")
    return True


async def delete_cloudsql_user(project: str, instance: str, name: str,
                               *, host: str = "") -> bool:
    """Async wrapper for :func:`_delete_cloudsql_user_sync`."""
    return await _az._to_thread(_delete_cloudsql_user_sync, project, instance, name, host=host)


def _list_cloudsql_users_sync(project: str, instance: str) -> list:
    """``users.list`` -- the registry as the Admin API sees it. Note this MISSES
    principals created inside the database with ``CREATE ROLE``; it is used here only
    to read back what an IAM ``users.insert`` actually stored."""
    s = _az._authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    r = s.get(url)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return list((r.json() or {}).get("items") or [])


async def list_cloudsql_users(project: str, instance: str) -> list:
    """Async wrapper for :func:`_list_cloudsql_users_sync`."""
    return await _az._to_thread(_list_cloudsql_users_sync, project, instance)


def _execute_cloudsql_sql_sync(
    project: str, instance: str, database: str, statement: str,
    *, auto_iam_authn: bool = True, user: str = "", password_secret_version: str = "",
) -> list:
    """Run ``statement`` against ``database`` on ``instance`` through the Cloud SQL
    **Data API** (``instances.executeSql``) and return the result rows.

    No database connection is opened from here -- Google's control plane executes the
    SQL -- so this reaches a private-IP instance with no jump host, no relay and no VPC
    path. It authenticates as the *caller*: ``auto_iam_authn`` uses the dashboard's own
    service account as an IAM database user, otherwise a built-in ``user`` whose
    password comes from Secret Manager.

    ``executeSql`` returns **HTTP 200 even when the SQL failed** -- the failure is
    reported in a ``status`` object alongside an empty ``results`` envelope. Code that
    checked only the HTTP status would report every failed statement as a success, which
    on a rotation path leaves Password Safe holding a password the database never
    accepted. This therefore requires POSITIVE confirmation: an absent-or-OK ``status``
    *and* a well-formed ``results`` envelope. Never the mere absence of an error.

    Synchronous; callers wrap in ``_to_thread``."""
    s = _az._authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/executeSql"
    body: dict = {
        "sqlStatement": statement,
        "database": database,
        "partialResultMode": "FAIL_PARTIAL_RESULT",
    }
    if auto_iam_authn:
        body["autoIamAuthn"] = True
    else:
        body["user"] = user
        if password_secret_version:
            body["passwordSecretVersion"] = password_secret_version

    r = s.post(url, json=body)
    if not r.ok:
        detail = (r.text or "")[:400]
        low = detail.lower()
        if "executesql" in low and ("disabled" in low or "not enabled" in low):
            raise _az.GCPError(
                f"the Cloud SQL Data API is disabled on instance {instance}. Enable it: "
                f"gcloud sql instances patch {instance} --project={project} "
                f"--data-api-access={_SQL_DATA_API_ON}")
        if r.status_code == 403:
            raise _az.GCPError(
                f"executeSql on {instance} was denied (HTTP 403): {detail}. The caller "
                f"needs cloudsql.instances.executesql and cloudsql.instances.login -- "
                f"roles/cloudsql.instanceUser is the smallest predefined role with both.")
        raise _az.GCPError(f"executeSql on {instance} failed: HTTP {r.status_code} {detail}")

    payload = r.json() or {}
    # Positive confirmation, in this order: an explicit non-OK status is the failure the
    # HTTP code did not report, and a missing results envelope means we cannot prove the
    # statement ran at all.
    status = payload.get("status")
    if isinstance(status, dict) and status:
        code = status.get("code")
        if code not in (None, 0) or status.get("message") or status.get("errors"):
            raise _az.GCPError(
                f"executeSql on {instance} returned HTTP 200 but the statement failed: "
                f"{str(status)[:400]}")
    if "results" not in payload:
        raise _az.GCPError(
            f"executeSql on {instance} returned HTTP 200 with no results envelope, so the "
            f"statement cannot be confirmed to have run: {str(payload)[:300]}")
    return list(payload.get("results") or [])


async def execute_cloudsql_sql(project: str, instance: str, database: str, statement: str,
                               *, auto_iam_authn: bool = True, user: str = "",
                               password_secret_version: str = "") -> list:
    """Async wrapper for :func:`_execute_cloudsql_sql_sync`."""
    return await _az._to_thread(_execute_cloudsql_sql_sync, project, instance, database,
                            statement, auto_iam_authn=auto_iam_authn, user=user,
                            password_secret_version=password_secret_version)


# ── Regional Secret Manager, for executeSql's passwordSecretVersion ───────────
#
# The Data API accepts ONLY a regional secret. Handing it the global form --
# "projects/*/secrets/*/versions/*", which is what secrets_backend_service's
# write_gcp_sm creates and what the plugin article's own fasecret= example prints --
# fails with:
#
#   The provided Secret ID [...] does not match the expected format
#   [projects/*/locations/*/secrets/*/versions/*]
#
# So these cannot reuse the Secrets-page backend. Regional secrets also live behind a
# per-region endpoint (secretmanager.<region>.rep.googleapis.com) rather than the
# global host, and the installed google-cloud-secret-manager/gcloud may predate
# regional support entirely, so this is deliberately plain REST on the authed session.

def _regional_sm_base(region: str) -> str:
    return f"https://secretmanager.{region}.rep.googleapis.com/v1"


# ``resource_id`` rather than ``secret_id`` throughout: it is the secret's NAME, and the
# cleanup path below has to log it so an operator knows which one to remove by hand. A
# parameter named *secret* makes CodeQL's clear-text-logging query treat that name as
# the credential itself (py/clear-text-logging-sensitive-data). Renaming says what the
# value actually is instead of suppressing a query that is right to be suspicious. The
# credential is ``value``, which is never logged and never put in an error message.

def _write_regional_secret_sync(project: str, region: str, resource_id: str,
                                value: str) -> str:
    """Create (if absent) a REGIONAL secret and add ``value`` as a new version.
    Returns the full version resource name for ``passwordSecretVersion``.

    Synchronous; callers wrap in ``_to_thread``."""
    import base64

    s = _az._authed_session()
    base = _regional_sm_base(region)
    parent = f"{base}/projects/{project}/locations/{region}/secrets"

    r = s.post(f"{parent}?secretId={resource_id}", json={})
    # 409 is the secret already existing from an earlier onboarding of the same row --
    # expected on a re-register, and we add a new version below regardless.
    if not r.ok and r.status_code != 409:
        raise _az.GCPError(
            f"could not create the regional secret {resource_id!r} in {region} "
            f"(HTTP {r.status_code}): {(r.text or '')[:300]}")

    payload = base64.b64encode(value.encode()).decode()
    vr = s.post(f"{parent}/{resource_id}:addVersion", json={"payload": {"data": payload}})
    if not vr.ok:
        # Deliberately no response body here: this is the one request that CARRIED the
        # credential, so echoing what came back is the wrong habit to build even though
        # Google does not mirror the payload.
        raise _az.GCPError(
            f"could not add a version to the regional secret {resource_id!r} in "
            f"{region} (HTTP {vr.status_code})")
    return f"projects/{project}/locations/{region}/secrets/{resource_id}/versions/latest"


async def write_regional_secret(project: str, region: str, resource_id: str,
                                value: str) -> str:
    """Async wrapper for :func:`_write_regional_secret_sync`."""
    return await _az._to_thread(_write_regional_secret_sync, project, region, resource_id,
                            value)


def _delete_regional_secret_sync(project: str, region: str, resource_id: str) -> bool:
    """Best-effort delete of a regional secret. Returns whether it is gone.

    Never raises: this only ever runs in a cleanup path, where the credential having
    been *used* already matters more than the tidy-up, and a failure here must not
    mask the outcome of the statement it was staged for."""
    try:
        s = _az._authed_session()
        base = _regional_sm_base(region)
        r = s.delete(f"{base}/projects/{project}/locations/{region}/secrets/{resource_id}")
        if r.ok or r.status_code == 404:
            return True
        _az.logger.warning("gcp: regional secret %s in %s not deleted (HTTP %s) — it holds an "
                       "admin credential, remove it by hand", resource_id, region,
                       r.status_code)
    except Exception as exc:  # noqa: BLE001
        _az.logger.warning("gcp: regional secret %s in %s not deleted (%s) — it holds an "
                       "admin credential, remove it by hand", resource_id, region, exc)
    return False


async def delete_regional_secret(project: str, region: str, resource_id: str) -> bool:
    """Async wrapper for :func:`_delete_regional_secret_sync`."""
    return await _az._to_thread(_delete_regional_secret_sync, project, region, resource_id)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
