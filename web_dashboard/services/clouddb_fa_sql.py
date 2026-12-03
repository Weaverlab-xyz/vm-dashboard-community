"""Functional-account SQL for the managed-database layer.

Split out of cloud_database_service.py: the SQL statements and Secret Manager staging the
GCP Cloud SQL path uses to mint, grant and report on a Password Safe functional account
(`_create_db_managed_user_gcp`, `_apply_fa_grant_gcp`, the `_fa_*_statement` builders and the
IAM-user derivation helpers). No test patches a name defined here.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers are reached as `_az.NAME` at call time so
a test patching them on cloud_database_service still reaches this code. See
docs/design/module-splits.md."""
from ..database import CloudDatabase
from sqlalchemy.orm import Session


def _fa_login_password(db_id: str) -> str:
    """The dedicated functional-account login's password: read it back, or mint and
    persist one. Never a fresh password on a path that has already run.

    Persisting is load-bearing, not tidiness. ``create_functional_account_on_platform``
    resolves a DUPLICATE by (platform, account name, display name) and returns the
    existing account's id -- it does not update the password, and ``ps_api_service`` has
    no update path at all. Both of those identity components are derived from the row and
    are therefore stable across attempts, while ``users.insert`` *does* reset an existing
    user's password to whatever it is handed. So a freshly generated password on a second
    register would move the DATABASE and leave Password Safe holding the old one: every
    action then fails 18456 -> ``401 DB_AUTH_FAILED``, with no remedy reachable from the
    UI. Reading the stored value back makes run N and run N+1 agree by construction.
    The case it exists for is the partial failure: the functional account was created,
    ``register_managed_system`` then failed, and the operator re-runs. (A clean
    DEREGISTER is not that case -- it drops the login and this key together, see
    :func:`_drop_dedicated_fa_login` -- so the next register starts from nothing and
    mints afresh, which is equally correct.)

    ``get_fresh`` rather than ``get`` for the same reason ``run_provision_apply`` uses it
    on the admin credential: plain ``get``'s 5-second cache answers "" for a row that is
    certainly in ``app_config``, and here that would mint a SECOND password and write it
    over the first.

    The one case reuse cannot heal, because the API never returns a functional account's
    password: Password Safe holding something ELSE for this account name (an account from
    an earlier build, or an operator edit). That is reported as a remedy on the job log
    rather than guessed at."""
    from . import cloud_db_sql_service as sql
    key = f"clouddb/{db_id}/psfa"
    existing = _az.config_service.get_fresh(key)
    if existing:
        return existing
    password = sql.generate_password()
    _az.config_service.set(key, password)
    return password


def _iam_db_user_to_register(engine: str, sa_email: str) -> str:
    """The name to hand ``users.insert`` when registering IAM service account
    ``sa_email`` as a database principal — which is **not** always the email.

    **PostgreSQL rejects the email outright.** A Postgres role name is capped at
    NAMEDATALEN-1 = 63 characters and the Admin API validates against the target
    engine, so a perfectly ordinary service account overflows on length alone::

        bt-rotator@project-4e93c8e3-4e96-4bc0-9d1.iam.gserviceaccount.com   (65)

    which came back as ``HTTP 400 ... User name "..." to be created is too long
    (max 63)`` and failed the whole Register in Password Safe job at 25%. Google's
    documented form for PostgreSQL is the email with the ``.gserviceaccount.com``
    suffix dropped, which is both under the cap and the name the database then
    stores — so this is a correction, not a workaround for our own naming.

    MySQL is deliberately left as the email. Cloud SQL performs that engine's
    truncation itself (``users.list`` reads back ``bt-rotator`` / host ``%``, proven
    against a live instance), so pre-truncating here would swap a working call for an
    untested one. SQL Server never reaches this path — it has no IAM database
    authentication at all, see :func:`_iam_db_auth`."""
    email = (sa_email or "").strip()
    if engine == "postgres":
        return email.split(".gserviceaccount.com")[0]
    return email


def _derived_iam_db_user(engine: str, sa_email: str) -> str:
    """The in-database name Cloud SQL is *documented* to store for ``sa_email`` — the
    last-resort answer when :func:`_observed_iam_db_user` could not read the catalog.

    A different question from :func:`_iam_db_user_to_register`, and the two disagree on
    MySQL: there the email is what gets SENT and ``bt-rotator`` is what gets STORED.
    Deriving the sent name instead would name a principal the database does not have,
    which fails Verify with an unhelpful message. Prefer the read-back always; this is
    the branch that logs a warning."""
    email = (sa_email or "").strip()
    if engine == "mysql":
        # Local part, lowercased, capped at MySQL's 32-character username limit.
        return email.split("@")[0].lower()[:32]
    return _iam_db_user_to_register(engine, email)


def _observed_iam_db_user(users: list, sa_email: str) -> str:
    """Pick, from a ``users.list`` response, the in-database name Cloud SQL actually
    stored for IAM service account ``sa_email``.

    Read rather than derive. The documented transform is "drop
    ``.gserviceaccount.com``" on PostgreSQL and "local part, lowercased, truncated to
    32" on MySQL, but there is in-house precedent for GCP surfacing an unexpected
    principal name: on GKE the Kubernetes username for a key-based service account
    turned out to be the numeric ``uniqueId`` rather than the email, which silently
    nullified a role binding. A functional account naming a principal the database
    does not have fails Verify with an unhelpful message, so trust the catalog.

    Ranked: exact email, then equal local parts, then a stored name that is a prefix
    of the local part (MySQL's 32-character cap)."""
    want = (sa_email or "").strip().lower()
    local = want.split("@")[0]
    exact = same_local = truncated = ""
    for u in users or []:
        if str(u.get("type") or "").upper() != "CLOUD_IAM_SERVICE_ACCOUNT":
            continue
        name = str(u.get("name") or "").strip()
        if not name:
            continue
        low = name.lower()
        if low == want:
            exact = name
        elif low.split("@")[0] == local:
            same_local = same_local or name
        elif local and local.startswith(low.split("@")[0]):
            truncated = truncated or name
    return exact or same_local or truncated


def _fa_grant_statement(engine: str, *, fa_db_user: str, managed_user: str,
                        managed_host: str) -> str:
    """The grants the functional account needs to rotate ``managed_user``.

    PostgreSQL 16 — which is the module default, not an edge case — needs **BOTH** the
    ``CREATEROLE`` attribute and per-role ``ADMIN OPTION``, and this used to send only
    the second. The release note everyone quotes says "``CREATEROLE`` alone is no longer
    sufficient", which reads like ``ADMIN OPTION`` *replaced* it; it did not, it was
    *added*. ``AlterRole`` in ``src/backend/commands/user.c`` is unambiguous::

        if (dpassword && roleid != currentUserId)
            ereport(ERROR, errmsg("permission denied to alter role"),
                    errdetail("To change another role's password, the current user
                               must have the CREATEROLE attribute and the ADMIN
                               option on the role."));

    Live 2026-09-10 on ``clouddb-851e80ff``: with ``ADMIN OPTION`` granted and no
    ``CREATEROLE``, *Change Managed Account* failed as ``pq: permission denied to alter
    role``. That is the errmsg above — and the Data API does not relay the errdetail
    that names the missing half, which is why the message looks like the grant simply
    never landed.

    The least-privilege property survives, just not as stated. ``CREATEROLE`` is
    cluster-wide and does let the rotator create and drop roles; what it does NOT confer
    is the right to alter roles it has no ``ADMIN OPTION`` on, so a compromised rotation
    identity still cannot reset any account except the ``psafe_*`` ones Password Safe
    manages. Only self-rotation avoids ``CREATEROLE`` altogether ("ordinary roles can
    only change their own password"), and that is a ``cloud-run`` action.

    One string, two statements, one ``executeSql`` call — deliberately unlike the
    discovery grant, which is split out. These two are jointly required (neither is
    useful alone) and they share a prerequisite: the issuing admin needs ``ADMIN
    OPTION`` on the target, which it has for both roles because ``users.insert``
    created both. So they succeed together or fail together, and splitting them would
    buy two failure messages for one cause.

    Ordering matters on a retry: ``ALTER ROLE`` first, so an instance that already has
    the ``ADMIN OPTION`` from an earlier onboarding still picks up the attribute."""
    if engine == "postgres":
        return (f'ALTER ROLE "{fa_db_user}" WITH CREATEROLE; '
                f'GRANT "{managed_user}" TO "{fa_db_user}" WITH ADMIN OPTION;')
    if engine == "mysql":
        # No per-user equivalent of ADMIN OPTION here. Do NOT grant UPDATE on mysql.* —
        # Cloud SQL restricts DML on mysql.user.
        return f"GRANT CREATE USER ON *.* TO '{fa_db_user}'@'%';"
    if engine == "sqlserver":
        # ALTER ANY LOGIN is exactly enough and is what CustomerDbRootRole carries;
        # sysadmin is unavailable on Cloud SQL. Only needed when the functional account
        # drives the change — under self-rotation the login alters itself with
        # OLD_PASSWORD and needs no permission at all.
        return f"ALTER SERVER ROLE CustomerDbRootRole ADD MEMBER [{fa_db_user}];"
    return ""


def _fa_login_statement(engine: str, *, fa_db_user: str) -> str:
    """The statement that CREATES the functional account's own database login, or ``""``.

    The one credential in this feature the dashboard cannot issue: the login's password
    is the third ``:``-segment of the functional account's password in Password Safe, and
    Password Safe never returns a functional account's password over the API. So the
    dashboard can name the statement but not run it, which is why this is a job-log line
    and not a call."""
    if engine == "postgres":
        return (f'CREATE ROLE "{fa_db_user}" LOGIN PASSWORD '
                f"'<the functional account password's third :-segment>';")
    if engine == "mysql":
        return (f"CREATE USER '{fa_db_user}'@'%' IDENTIFIED BY "
                f"'<the functional account password's third :-segment>';")
    if engine == "sqlserver":
        return (f"CREATE LOGIN [{fa_db_user}] WITH PASSWORD = "
                f"'<the functional account password's third :-segment>';")
    return ""


def _report_fa_db_prereqs(db: Session, log_job_id: str, *, engine: str, fa_db_login: str,
                          managed_user: str, managed_host: str,
                          report_grant: bool) -> None:
    """Report, on the job, the database-side work the dashboard cannot do itself.

    Cloud-agnostic ON PURPOSE. Both of these used to live inside
    ``_create_db_managed_user_gcp``, which meant an Azure or AWS onboarding — the two
    clouds where a referenced account MUST carry a real per-server login — reported
    neither. Live 2026-09-02: an Azure postgres Verify failed with "password
    authentication failed for user 'psfa_pg'" and nothing on the provisioning job had
    ever mentioned that login."""
    login_stmt = _fa_login_statement(engine, fa_db_user=fa_db_login)
    if login_stmt:
        _az.job_service.append_job_log(
            db, log_job_id,
            f"Password Safe's functional account signs in to this database as "
            f"{fa_db_login!r}, which the dashboard cannot create — it does not have that "
            f"password. Create it as an admin, with the password matching the third "
            f"':'-segment of the functional account's password in Password Safe: "
            f"{login_stmt} Until then every action on this managed system fails as "
            f"\"password authentication failed for user '{fa_db_login}'\" — the same "
            f"error a wrong password gives, so it does not tell you which it is.")
    if report_grant:
        grant = _fa_grant_statement(engine, fa_db_user=fa_db_login,
                                    managed_user=managed_user, managed_host=managed_host)
        if grant:
            _az.job_service.append_job_log(
                db, log_job_id,
                f"Password Safe rotation needs the following on this database, which "
                f"the dashboard could not issue itself — run it as an admin: {grant}")


def _fa_discovery_grant_statement(engine: str, *, fa_db_user: str,
                                  fa_host: str = "%") -> str:
    """The extra grant ACCOUNT DISCOVERY needs on MySQL, or ``""``.

    ``CREATE USER`` confers no read of the account catalogue, so a functional account
    that can rotate every account on the instance still cannot ENUMERATE them: Discovery
    comes back as MySQL 1142. This is the one grant the rotation ladder does not already
    cover, and it is read-only — it adds "and can list account names" to "a compromised
    rotation identity can change passwords and nothing else", which is the weakest
    widening available.

    There is no privilege-free substitute. ``information_schema.USER_PRIVILEGES`` is
    derived from ``mysql.user`` and shows other principals' rows only to a caller that
    already has SELECT on it, and ``performance_schema.accounts`` sees only accounts that
    have CONNECTED and reports the client's connection host rather than the account's
    host qualifier — which breaks the ``user@host`` round-trip that makes a discovered
    account rotatable in the first place.

    PostgreSQL needs nothing: ``pg_roles`` is world-readable. SQL Server needs nothing
    either — ``sys.server_principals`` is readable by any login for its own rows and by
    ``CustomerDbRootRole`` for all of them, which the rotation grant already joins.
    """
    if engine != "mysql" or not fa_db_user:
        return ""
    # Do NOT reach for UPDATE ON mysql.* as a shortcut: Cloud SQL restricts DML on
    # mysql.user, and it would not help — this is a read.
    return f"GRANT SELECT ON mysql.user TO '{fa_db_user}'@'{fa_host or '%'}';"


def _fa_secret_resource_name(row_id: str) -> str:
    """The NAME of the regional secret holding the functional account's database
    password — not the password.

    Distinct from :func:`_grant_secret_id`, and the difference is lifetime: that one
    holds the master credential for the length of a single statement and is deleted in
    a ``finally``, while this one has to OUTLIVE the onboarding — the plugin reads it on
    every rotation. Sharing the id would have the grant's cleanup delete the credential
    the managed system depends on, on the way out of a successful onboarding.

    Named ``..._resource_name`` because the teardown path logs the value, and a name
    containing "secret" makes CodeQL read the log line as leaking the credential (see
    the note in :func:`_teardown_ps_onboarding`).
    """
    return f"clouddb-{row_id}-psfa"


def _fa_secret_version_configured() -> str:
    """The operator-staged functional-account secret version, if any."""
    return _az._cfg("clouddb_ps_gcp_fa_secret_version")


def _dbgcp_fa_secret_available(row: CloudDatabase) -> bool:
    """Whether a ``fasecret=`` value can be produced for this row.

    Cheap and side-effect-free, so the onboarding gate can ask before anything is
    created. It answers "is there a route to one", not "does one exist yet": in
    ``create`` mode the dashboard stages the credential it minted, which is a route
    even before the secret is written.
    """
    if _fa_secret_version_configured():
        return True
    # "reference" mode names an account whose password the dashboard has never seen, so
    # there is nothing to stage and the config key is the only source. A registered
    # database has no minted admin credential either.
    return (_ps_fa_mode(row.engine, row.cloud) != _az._FA_MODE_REFERENCE
            and (getattr(row, "source", None) or "provisioned") != "registered")


async def _stage_fa_secret_gcp(db: Session, *, row: CloudDatabase, log_job_id: str,
                               project: str, region: str, password: str) -> str:
    """Mirror the functional account's database password into a REGIONAL secret and
    return the version resource name for ``fasecret=``. ``""`` on failure.

    This is the mirror the ``cloud-run`` channel exists to avoid, and it is written
    down as such on the job rather than done quietly: Password Safe is meant to be the
    sole authority for this credential, and after this there are two. Nothing re-syncs
    the copy, so rotating the functional account itself breaks every subsequent
    rotation of the accounts it manages until the secret is updated by hand.

    It is still the right thing to offer, because the alternative for SQL Server on the
    control plane is no address at all. The recommendation stays cloud-run.
    """
    from . import gcp_service

    if not (project and region and password):
        return ""
    resource_id = _fa_secret_resource_name(row.id)
    try:
        version = await gcp_service.write_regional_secret(
            project, region, resource_id, password)
    except Exception as exc:  # noqa: BLE001
        _az.logger.warning("clouddb: could not stage the functional-account secret for %s: %s",
                       row.id, exc)
        _az.job_service.append_job_log(
            db, log_job_id,
            f"Could not stage the functional account's password in a regional Secret "
            f"Manager secret ({exc}) — the data-api SQL Server address needs one "
            f"(fasecret=), so this database cannot be onboarded on that channel. Use "
            f"the cloud-run channel, or stage the secret yourself and set "
            f"clouddb_ps_gcp_fa_secret_version.")
        return ""
    _az.job_service.append_job_log(
        db, log_job_id,
        f"Mirrored the functional account's password into the regional secret "
        f"{resource_id} ({region}) for the data-api address's fasecret= option. "
        f"NOTE: Password Safe is no longer the sole authority for this credential — "
        f"nothing re-syncs the copy, so rotating the functional account itself will "
        f"break rotations until you update the secret. The cloud-run channel avoids "
        f"this entirely.")
    return version


def _grant_secret_id(row_id: str) -> str:
    """Regional-secret id for the one-shot admin credential the grant runs as.

    Deliberately NOT ``cloud_db_adapter_service.secret_key``'s ``clouddb-<id>-admin``:
    that secret is the db_grant adapter's long-lived credential, and this one is deleted
    the moment the statement returns. Sharing the id would make onboarding a database
    revoke a paired adapter's password."""
    return f"clouddb-{row_id}-psgrant"


async def _apply_fa_grant_gcp(db: Session, *, row: CloudDatabase, log_job_id: str,
                              engine: str, project: str, instance: str, region: str,
                              database: str, admin_username: str, admin_password: str,
                              grant: str, purpose: str = "rotation grant") -> bool:
    """Issue the functional account's GRANT ourselves, as the built-in admin, over the
    Data API. Returns whether it was applied.

    ``executeSql`` authenticates as the *caller*, and the dashboard's own service
    account is not a privileged database principal — which is why this cannot simply be
    an ``autoIamAuthn`` call, and why this step used to be reported for an operator to
    run by hand. The way through is the Data API's other authentication mode: a built-in
    ``user`` whose password comes from Secret Manager. The dashboard already holds this
    database's admin credential (it minted it), so it can stage it, execute one
    statement as that admin, and take it back out again.

    The secret is REGIONAL and is deleted in ``finally``. Both matter:

    * The Data API rejects the global secret form outright — including the exact
      ``fasecret=projects/<p>/secrets/<s>/versions/latest`` shape the plugin article
      documents — with "does not match the expected format
      [projects/*/locations/*/secrets/*/versions/*]".
    * Leaving it behind would park the database's master password in Secret Manager
      permanently to save one API call on a path that runs once per database.

    Never raises. A failure here leaves the database and the managed user exactly as
    they were and falls back to reporting the statement on the job, because a grant the
    operator can still run by hand is a far better outcome than an onboarding that
    unwinds itself over a permissions problem on one statement."""
    from . import gcp_service

    if not (grant and admin_password and admin_username and region):
        return False
    secret_id = _grant_secret_id(row.id)
    version = ""
    try:
        version = await gcp_service.write_regional_secret(
            project, region, secret_id, admin_password)
        await gcp_service.execute_cloudsql_sql(
            project, instance, database, grant,
            auto_iam_authn=False, user=admin_username,
            password_secret_version=version)
    except Exception as exc:  # noqa: BLE001
        # The statement, not the exception, is what the operator needs: this is the one
        # step whose manual fallback is a single line they can paste.
        _az.logger.warning("clouddb: could not apply the PS %s on %s db_id=%s: %s",
                       purpose, instance, row.id, exc)
        _az.job_service.append_job_log(
            db, log_job_id,
            f"Could not apply the Password Safe {purpose} automatically ({exc}) — "
            f"run it as an admin on {database}: {grant}")
        return False
    finally:
        if version:
            await gcp_service.delete_regional_secret(project, region, secret_id)

    _az.job_service.append_job_log(
        db, log_job_id,
        f"Applied the Password Safe {purpose} as {admin_username} on "
        f"{database}: {grant}")
    _az.logger.info("clouddb: applied PS %s on %s db_id=%s engine=%s",
                purpose, instance, row.id, engine)
    return True


async def _create_db_managed_user_gcp(db: Session, *, row: CloudDatabase,
                                      log_job_id: str, engine: str,
                                      tf_variables: dict) -> dict:
    """GCP counterpart of :func:`_create_db_managed_user`, and much the simplest of the
    three: **there is no jump host.**

    AWS runs the DB client on the ECS gateway over SSM and Azure runs it on the shared
    jump VM over Run Command, because neither has line-of-sight to a private database
    any other way. GCP does: ``users.insert`` on the Cloud SQL Admin API creates the
    dedicated managed user with no database connection at all, so a private-IP instance
    needs no relay, no peering and no client image. This also means the whole jump-host
    apparatus the other two carry — client images, the RSA key pair, the key-drop
    commands — has no counterpart here.

    Returns the onboarding context. Raises on failure so the caller falls back to admin
    staging."""
    from . import gcp_service
    from . import cloud_db_sql_service as sql
    project = (tf_variables.get("project") or _az._cfg("gcp_project")
               or _az._cfg("gcp_project_id"))
    instance = row.instance_id
    if not project or not instance:
        raise _az.CloudDatabaseError(
            f"GCP Cloud SQL onboarding needs both a project ({project!r}) and an "
            f"instance name ({instance!r}) — the instance connection name is built from "
            f"them plus the region")
    region = row.region or _az._cfg("gcp_region")
    db_name = _az.connection_db_name(row, tf_variables)
    admin_username = tf_variables.get("master_username") or "dbadmin"
    port = row.port or sql.default_port(engine)
    channel = _az._gcp_channel(engine)

    # Which authentication the DATABASE session uses on this channel. One fact, three
    # consumers below — see _iam_db_auth for why SQL Server is the exception.
    iam_db_auth = _az._iam_db_auth(engine, channel)

    # 1. Per-instance prerequisites, but ONLY for the control-plane channel. cloud-run
    #    opens a real database connection from a service inside the VPC, so it needs
    #    neither the Data API nor IAM database authentication. On data-api the Data API
    #    itself is always needed; the IAM flag is passed through iam_db_auth, because
    #    Cloud SQL for SQL Server has no IAM database auth to enable in the first place
    #    and asking for it is a patch that cannot succeed. Patching an instance for a
    #    channel that will not use it is a change we have no reason to make.
    if channel == "data-api":
        await gcp_service.ensure_cloudsql_rotation_prereqs(project, instance,
                                                           iam_auth=iam_db_auth)

    # 2. The dedicated managed user (the rotation target — never the master admin).
    #    A MySQL account is identified by user@host, and cloud_db_sql_service's own
    #    MySQL path creates '<user>'@'%', so match it here and carry the host forward:
    #    the plugin refuses to assume one.
    managed_user = _az._managed_user_name(row.id)
    managed_pw = sql.generate_password()
    managed_host = "%" if engine == "mysql" else ""
    await gcp_service.create_cloudsql_user(project, instance, managed_user,
                                           password=managed_pw, host=managed_host)

    # 3. Who the functional account authenticates to the DATABASE as.
    #
    #    On data-api that is an IAM database user, so the functional account needs no
    #    stored database password at all — its credential is a short-lived OAuth token
    #    minted per connection. Register the rotator, then read back the name the
    #    database actually stored (see _observed_iam_db_user).
    #
    #    Everywhere else the functional account is a real database login with a real
    #    password: on cloud-run because the service opens a genuine connection, and on
    #    data-api + SQL SERVER because that engine has no IAM database authentication at
    #    all.
    #
    #    On cloud-run + SQL Server the dashboard mints that login ITSELF — a dedicated
    #    per-database principal, not the built-in admin this database was provisioned
    #    with. Reusing the admin is what this used to do, and it is wrong in two
    #    directions at once: it hands Password Safe the dashboard's own provisioning
    #    credential, so a *Change Functional Account* rotates `sqlserver` out from under
    #    clouddb/<id>/admin and silently breaks the grant path, the PRA tunnel and
    #    decommission with nothing to notice it; and it gives the rotation identity every
    #    right on the instance when CustomerDbRootRole — or, under self-rotation, no
    #    privilege whatsoever — is enough. users.insert can create that login without a
    #    database connection, which is the whole reason this is possible here and not on
    #    the other two clouds.
    #
    #    data-api + SQL Server still takes the admin, deliberately: its password is read
    #    by the Data API out of Secret Manager (the fasecret= option staged in step 5),
    #    so a second, dashboard-minted credential there would be a second authority for
    #    a credential that already has two. Narrowing the new behaviour to cloud-run
    #    keeps that path byte-identical.
    #
    #    The two channels also differ in WHERE the password goes. cloud-run puts it in
    #    the composite, so Password Safe stays the sole authority. data-api cannot, for
    #    the reason above.
    rotator = _az._cfg("clouddb_ps_gcp_rotator_service_account")
    fa_db_user = ""
    fa_db_password = ""
    # "reference" mode is the operator's own account, whose login and password the
    # dashboard has never seen — there is nothing for it to mint, and minting anyway
    # would create a principal Password Safe is not configured to use.
    dedicated_fa = (channel == "cloud-run" and engine == "sqlserver"
                    and _ps_fa_mode(engine, row.cloud) != _az._FA_MODE_REFERENCE)
    if dedicated_fa:
        fa_db_user = _az._fa_db_user_name(row.id)
        fa_db_password = _fa_login_password(row.id)
        # users.insert resets an existing user's password to the value passed, so a
        # retry converges onto the PERSISTED credential rather than moving the database
        # away from what Password Safe already holds — see _fa_login_password.
        await gcp_service.create_cloudsql_user(project, instance, fa_db_user,
                                               password=fa_db_password)
        _az.logger.info("clouddb: dedicated functional-account login %r created via "
                    "users.insert on %s db_id=%s", fa_db_user, instance, row.id)
    elif not iam_db_auth:
        fa_db_user = admin_username
    elif rotator:
        # The registered name is engine-dependent and PostgreSQL will not take the
        # email — see _iam_db_user_to_register. Not the same question as what the
        # database then STORES, which is read back below.
        await gcp_service.create_cloudsql_user(
            project, instance, _iam_db_user_to_register(engine, rotator),
            iam_service_account=True)
        try:
            fa_db_user = _observed_iam_db_user(
                await gcp_service.list_cloudsql_users(project, instance), rotator)
        except Exception as exc:
            _az.logger.warning("clouddb: could not read back the IAM database user for %s "
                           "on %s: %s", rotator, instance, exc)
        if not fa_db_user:
            fa_db_user = _derived_iam_db_user(engine, rotator)
            _az.logger.warning("clouddb: IAM database user for %s not found in users.list on "
                           "%s — falling back to the derived name %r, which Verify will "
                           "reject if the database stored something else",
                           rotator, instance, fa_db_user)

    # 4. The functional account still needs rights over the managed principal. That is
    #    SQL, and executeSql authenticates as the CALLER, so the dashboard cannot issue
    #    it as itself. It CAN issue it as the built-in admin whose credential it minted,
    #    which is what _apply_fa_grant_gcp does — one statement, over a regional secret
    #    that is deleted again immediately. Reporting the statement for an operator to
    #    run by hand stays as the fallback, never as the first answer.
    #    Self-rotation needs none of it: the managed account authenticates as itself and
    #    alters itself, which is the strongest argument for turning it on.
    admin_password = (tf_variables.get("master_password")
                      or tf_variables.get("administrator_password")
                      or tf_variables.get("admin_password")
                      or _az.config_service.get(f"clouddb/{row.id}/admin") or "")
    self_rotating = (channel == "cloud-run"
                     and _az.config_service.get_bool("clouddb_ps_self_rotation", False))
    # Nothing to grant when the functional account IS the built-in admin: it already
    # carries every right over every principal on the instance, and issuing the
    # statement anyway asks the admin to add itself to a role it is already in.
    fa_is_admin = bool(fa_db_user) and fa_db_user == admin_username
    grant = "" if (self_rotating or fa_is_admin) else _fa_grant_statement(
        engine, fa_db_user=fa_db_user, managed_user=managed_user,
        managed_host=managed_host)
    # 4a. Name the login the dashboard just minted, and say what it does and does not
    #     need. Reported from HERE rather than through _report_fa_db_prereqs, whose every
    #     clause ("which the dashboard cannot create — it does not have that password")
    #     is false for this one: that reporter exists for the login an OPERATOR owns in
    #     "reference" mode, and _fa_db_login is structurally "" in "create" mode, so it
    #     cannot be reached from this path anyway.
    #     The grant remedy below is the conditional half. When self-rotation is OFF the
    #     unconditional fallback further down prints the statement on its own — this line
    #     must not duplicate it, so it only speaks up when there is nothing to print.
    if dedicated_fa:
        if self_rotating:
            # Name the grant it does NOT need, because turning self-rotation off later
            # is the change that starts needing it — and by then this job is history.
            needs = ("Self-rotation is on, so it needs no rights over the managed "
                     "account. Turning clouddb_ps_self_rotation off would also require: "
                     + _fa_grant_statement(engine, fa_db_user=fa_db_user,
                                           managed_user=managed_user,
                                           managed_host=managed_host))
        else:
            # The statement itself is printed by the unconditional fallback below;
            # duplicating it here would have an operator paste it twice.
            needs = "Self-rotation is off, so it also needs the grant below."
        _az.job_service.append_job_log(
            db, log_job_id,
            f"Password Safe's functional account signs in to this database as "
            f"{fa_db_user!r}, a dedicated login the dashboard created for it — the "
            f"built-in {admin_username!r} admin credential is not shared with Password "
            f"Safe. {needs}")
    # The functional account's own DB login is a prerequisite too, and it is reported
    # from the cloud-agnostic path (_report_fa_db_prereqs) rather than here: this
    # function only ever runs for GCP, and Azure/AWS are the two clouds where a
    # referenced account MUST carry a real per-server login. Reporting it here also
    # named a login the dashboard had just created itself — on data-api under IAM
    # database authentication that is create_cloudsql_user's rotator.
    if grant and fa_db_user:
        applied = False
        if channel == "data-api":
            # Only here is the Data API known to be on — step 1 enables it for this
            # channel and deliberately does not for cloud-run. Turning it on merely to
            # issue the grant would change the instance for a channel that will never
            # use it, which is the change that comment declines to make.
            applied = await _apply_fa_grant_gcp(
                db, row=row, log_job_id=log_job_id, engine=engine, project=project,
                instance=instance, region=region,
                # db_name is already connection_db_name's answer, which resolves SQL
                # Server to master on its own — ALTER SERVER ROLE is server-scoped and
                # lives there. Re-deciding that here would be a sixth inline copy of the
                # ternary that resolver exists to have exactly one of.
                database=db_name,
                admin_username=admin_username, admin_password=admin_password,
                grant=grant)
        if not applied:
            _az.job_service.append_job_log(
                db, log_job_id,
                f"Password Safe rotation needs the following on this database, which "
                f"the dashboard could not issue itself — run it as an admin: {grant}")

    # 4b. ACCOUNT DISCOVERY on MySQL needs a SECOND grant, and it is issued as a second
    #     statement rather than appended to the one above. Deliberately: whether Cloud
    #     SQL permits SELECT on mysql.user at all is still unconfirmed against a live
    #     instance, and packing the two into one call would let that open question take
    #     the ROTATION grant down with it. Rotation is the feature; Discovery is the
    #     convenience. So this runs last, its failure is reported as its own remedy, and
    #     onboarding continues either way.
    #     Nothing to do when the functional account is the built-in admin, which already
    #     reads the catalogue, and nothing to do off data-api — cloud-run enumerates
    #     accounts through the DB-Ops service as its own login.
    discovery_grant = "" if fa_is_admin else _fa_discovery_grant_statement(
        engine, fa_db_user=fa_db_user, fa_host="%")
    if discovery_grant and fa_db_user and channel == "data-api":
        if not await _apply_fa_grant_gcp(
                db, row=row, log_job_id=log_job_id, engine=engine, project=project,
                instance=instance, region=region, database=db_name,
                admin_username=admin_username, admin_password=admin_password,
                grant=discovery_grant, purpose="account-discovery grant"):
            _az.job_service.append_job_log(
                db, log_job_id,
                f"Account Discovery on this MySQL instance needs one further grant, "
                f"which the dashboard could not issue itself. Rotation and Verify are "
                f"unaffected and work without it; Discovery returns MySQL 1142 until it "
                f"is applied — run it as an admin: {discovery_grant}")

    # 5. data-api + SQL Server only: the address's fasecret= option. With no IAM
    #    database authentication the Data API has to be handed the functional account's
    #    password out of Secret Manager, so unlike every other GCP path there is a
    #    credential to stage. An operator-supplied version wins — in "reference" mode it
    #    is the only possible source, because the dashboard has never seen that
    #    account's password.
    fa_secret_version = ""
    if channel == "data-api" and not iam_db_auth:
        fa_secret_version = _fa_secret_version_configured()
        if not fa_secret_version and _ps_fa_mode(engine, row.cloud) != _az._FA_MODE_REFERENCE:
            fa_secret_version = await _stage_fa_secret_gcp(
                db, row=row, log_job_id=log_job_id, project=project, region=region,
                password=admin_password)

    _az.logger.info("clouddb: managed DB user %r created via Cloud SQL users.insert on %s "
                "db_id=%s channel=%s iam_db_auth=%s fa_db_user=%r dedicated_fa=%s "
                "(no jump host)",
                managed_user, instance, row.id, channel, iam_db_auth, fa_db_user,
                dedicated_fa)
    return {"managed_user": managed_user, "managed_pw": managed_pw,
            "managed_user_host": managed_host, "project": project, "instance": instance,
            "fa_db_user": fa_db_user, "region": region, "db_name": db_name,
            "admin_username": admin_username, "client_image": "", "port": port,
            "channel": channel, "iam_db_auth": iam_db_auth,
            # Non-empty ONLY where the dashboard minted the login above. The composite
            # builder prefers this over re-reading the config store, so the credential
            # Password Safe is handed comes from the same function that wrote it to the
            # database — one source, not two that can disagree.
            "fa_db_password": fa_db_password,
            "fa_secret_version": fa_secret_version}


def _ps_fa_mode(engine: str = "", cloud: str = "") -> str:
    """Where the DB plugin's functional account comes from: ``"reference"`` (the
    operator created it and named it in config -- VM/k8s parity) or ``"create"``
    (mint one per database from the configured credential material -- legacy default).
    An explicit choice, never inferred from a blank field.

    Resolved most-specific-first: per ENGINE, then per CLOUD, then the global key. The
    two modes are not a preference, they are a consequence of whether the functional
    account carries a PER-DATABASE secret:

    * Where it does not -- GCP ``data-api`` under IAM database authentication, whose
      composite is ``-:-:-`` -- one operator-owned account serves every database, and
      ``reference`` is the better answer for the same reason it is on the VM and k8s
      paths: nothing per-database is stored, and decommission deletes nothing.
    * Where it does -- GCP ``cloud-run``, which opens a real database connection and
      needs a real login, and the Azure Run Command plugins -- a single shared account
      cannot hold N databases' passwords, so the dashboard must mint one per database.

    SQL Server on Cloud SQL is the case that forces this to be per-engine: it has no
    IAM database authentication, so it lands on ``cloud-run`` and needs ``create``,
    while PostgreSQL and MySQL on the same cloud want ``reference``. A single global
    switch cannot express that, and picking either one breaks the other engines.

    ``cloud`` is the axis the per-engine keys cannot express either, in the other
    direction: one ``..._mode_postgres`` governs Azure postgres AND GCP postgres, and
    those two want opposite answers. It resolves BELOW engine so that GCP's SQL Server
    override still wins over a cloud-wide setting -- engine is the finer axis where the
    two disagree -- and ABOVE the global, so a single Azure key can override a global
    ``reference`` without touching GCP.

    Above both sits ONE cloud+engine rung, ``..._mode_<cloud>_<engine>``. The three
    coarser rungs can already express every live combination -- with ``..._mode_sqlserver``
    left BLANK, per-cloud ``reference`` on AWS/Azure and a global ``create``, all of them
    land correctly -- but only implicitly: the working configuration depends on a key
    being unset, and the obvious operator action (setting ``..._mode_sqlserver=reference``
    to match the ``psfa_mssql`` accounts that AWS and Azure genuinely use) silently takes
    GCP SQL Server's dedicated login away with it. This rung makes that one cell sayable
    directly. It is deliberately not a complete nine-key tier: it falls THROUGH when
    blank, so it changes no default and can never outrank a key an operator actually set
    -- which is the failure the per-cloud rung's own comment in ``config.py`` warns
    about, and the reason a mode is never inferred from a blank field.

    The winning key is logged, because "the key I set was ignored" is otherwise
    indistinguishable from "the mode I set did nothing"."""
    engine = (engine or "").strip().lower()
    cloud = (cloud or "").strip().lower()
    for key in (f"clouddb_ps_functional_account_mode_{cloud}_{engine}"
                if (cloud and engine) else "",
                f"clouddb_ps_functional_account_mode_{engine}" if engine else "",
                f"clouddb_ps_functional_account_mode_{cloud}" if cloud else "",
                "clouddb_ps_functional_account_mode"):
        val = _az._cfg(key).strip().lower() if key else ""
        if val:
            _az.logger.info("clouddb: functional-account mode %r for cloud=%r engine=%r "
                        "from %s", val, cloud, engine, key)
            return val
    return "create"


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
