"""Password Safe onboarding for the managed-database layer.

Split out of cloud_database_service.py: resolving the functional account a database logs in
with, admitting an instance to the dbops invoker, and registering the database as a Password
Safe managed system (`_resolve_db_functional_account`, `_onboard_ps_managed_systems`,
`_register_ps_native_db`, `_ps_onboard_post_hoc`, `run_ps_register` and the PRA Vault path).

`_stash_on_job` deliberately stays in cloud_database_service: a test replaces it and
`_onboard_ps_managed_systems` calls it, so it is reached here as `_az._stash_on_job`.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers are reached as `_az.NAME` at call time so
a test patching them on cloud_database_service still reaches this code. See
docs/design/module-splits.md."""
import base64
import json
from ..database import CloudDatabase
from typing import Optional
from sqlalchemy.orm import Session


def _fa_db_login(*, mode: str, fa_key: str) -> str:
    """The database login the plugin will sign in as, or ``""`` when there is no
    prerequisite for an operator to satisfy.

    Non-empty only for a REFERENCED account whose name carries a login half
    (``<mode>:<dbLogin>``), because that login is the one principal the dashboard never
    creates. In ``create`` mode the account it mints signs in as the database's own
    minted admin, which exists by definition; on GCP under IAM database authentication
    the referenced account has no login half at all (its composite is ``-:-:-``) and the
    rotator IAM user is created by ``create_cloudsql_user`` — so both answer ``""``."""
    if mode != _FA_MODE_REFERENCE:
        return ""
    return (_az._cfg(fa_key) or "").strip().partition(":")[2].strip()


def _iam_db_auth(engine: str, channel: str) -> bool:
    """Whether this (engine, channel) authenticates the DATABASE session with an IAM
    token rather than a stored password.

    The single fact three separate decisions used to spell out independently, and got
    wrong together for SQL Server: whether to enable the IAM-database-authentication
    flag, whether the functional account's database user is an IAM principal or a real
    login, and whether the address carries ``iam=true`` or ``fasecret=``.

    Cloud SQL for SQL Server supports IAM authentication for instance and backup
    operations only, **never for database operations** — so on the control plane it is
    the one engine that must take the stored-password route, and the plugin *rejects*
    ``iam=`` on it rather than ignoring it.
    """
    return channel == "data-api" and engine != "sqlserver"


_FA_MODE_REFERENCE = "reference"

# The "{engine} SSM Custom Plugin" address's assumeRole segment is Substring(0,12)'d
# unconditionally by the plugin (that is how an "arn:aws:iam:" prefix is detected), so
# anything shorter crashes every credential action. The placeholder is exactly 12
# characters, which is also the minimum ps_resource_service._DBSSM_MIN_ASSUME_ROLE_LEN
# enforces — the round-trip test pins the two modules together.
_DBSSM_ASSUME_ROLE_PLACEHOLDER = "NoAssumeRole"


def _dbssm_assume_role() -> str:
    """The address's assumeRole segment: a full IAM role ARN for the cross-account
    EC2-broker mode, else the placeholder. A configured value too short for the
    plugin's ``Substring(0,12)`` is coerced rather than shipped — ``local`` was this
    key's own pre-spec default, so rows persisted under it are healed here instead of
    crashing the first rotation with "Index and length must refer to a location
    within the string"."""
    role = (_az._cfg("clouddb_ps_ssm_account_suffix") or "").strip()
    if len(role) >= len(_DBSSM_ASSUME_ROLE_PLACEHOLDER):
        return role
    if role and role.lower() != "local":
        _az.logger.warning(
            "clouddb: clouddb_ps_ssm_account_suffix %r is shorter than 12 characters, "
            "which crashes the SSM DB plugin (Substring(0,12)) — using %r; set a full "
            "IAM role ARN or leave the field blank", role,
            _DBSSM_ASSUME_ROLE_PLACEHOLDER)
    return _DBSSM_ASSUME_ROLE_PLACEHOLDER


def _dbssm_fa_fields(*, admin_user: str, admin_password: str,
                     access_key_id: str, secret_access_key: str) -> tuple:
    """Functional-account ``(username, password)`` for the "{engine} SSM Custom Plugin".

    Username is ``<mode>:<dbAdminUser>`` and the password is ALWAYS the three-part
    ``<accessKeyId>:<secretAccessKey>:<dbAdminPassword>`` — the plugin splits both
    BEFORE it looks at the mode, so EC2 mode (no access-key pair configured) still
    ships the two ``x`` placeholders. The mode is selected by the key pair's presence:
    with both, parts 1–2 are the credentials Password Safe calls AWS with (IAM mode);
    without, the broker host's own AWS credentials are used and parts 1–2 are ignored.
    The DB admin credential rides part 3 in both modes — Verify Functional Account
    logs into the database with it, and the mssql/mysql managed-account change ships
    ``<newMaPwd>;<faDbPwd>`` through it."""
    mode = "IAM" if (access_key_id and secret_access_key) else "EC2"
    for label, value in (("DB admin username", admin_user),
                         ("AWS access key id", access_key_id),
                         ("AWS secret access key", secret_access_key),
                         ("DB admin password", admin_password)):
        if ":" in (value or ""):
            raise _az.CloudDatabaseError(
                f"the {label} contains ':', the SSM DB plugin's functional-account "
                f"field delimiter — the credential would mis-split at every "
                f"verify/change action")
    return (f"{mode}:{admin_user}",
            f"{access_key_id or 'x'}:{secret_access_key or 'x'}:{admin_password}")


def _normalise_gcp_sa_key(raw: str, *, source: str) -> tuple:
    """Validate a service-account key and return ``(base64, client_email)``.

    Raw JSON (what ``keys create`` writes) and base64-of-JSON are both accepted, and JSON
    is encoded HERE rather than passed through. It must not reach Password Safe unencoded:
    the plugin's ``GcpKeyReader`` shape-sniffs a leading ``{`` and treats the WHOLE
    password as key material, silently discarding the database password in segment 3 —
    and the key's own colons would mis-split the composite before that anyway.

    The checks mirror ``GcpKeyReader.Validate`` deliberately, so a bad key fails at the
    click with its source named, rather than days later inside the plugin. Length is NOT
    one of them: the plugin's 1000-character cap fires only from ``ChangeFunctionalAccount``
    (the write-back), no GCP key can get under it (``keys create`` offers RSA-2048 alone
    and its PEM is ~1.7 KB by itself), and Password Safe has been observed storing a
    3212-character composite intact. Nor does the dashboard hit the OTHER 1000-character
    cap: that one is client-side in ``ps-cli``/``secrets_safe_library``, and this account
    is created by a REST ``POST FunctionalAccounts`` in ``ps_api_service`` — the same
    route ``ps-cli raw POST`` takes, which is exactly why it is not subject to it.

    ``source`` names where the key came from, because both sources reach this validator
    and an operator needs to know which one to go and fix.
    """
    if raw.startswith("{"):
        try:
            key = json.loads(raw)
        except ValueError as exc:
            raise _az.CloudDatabaseError(
                f"{source} starts with '{{' but is not valid JSON: {exc}") from exc
        b64 = base64.b64encode(
            json.dumps(key, separators=(",", ":")).encode("utf-8")).decode("ascii")
    else:
        # Strip a line-wrapped paste, as GcpKeyReader.StripWhitespace does on the way in.
        b64 = "".join(raw.split())
        try:
            key = json.loads(base64.b64decode(b64, validate=True).decode("utf-8"))
        except Exception as exc:
            raise _az.CloudDatabaseError(
                f"{source} is neither raw JSON nor the base64 of a JSON key file ({exc}) "
                f"— which is the plugin's own late error, checked here instead. Paste the "
                f"key document, or its base64 (base64 -w0 key.json)") from exc
    if not isinstance(key, dict):
        raise _az.CloudDatabaseError(
            f"{source} is not a JSON object — it must be the whole key document written "
            f"by 'gcloud iam service-accounts keys create'")
    key_type = key.get("type") or "service_account"
    if key_type != "service_account":
        raise _az.CloudDatabaseError(
            f"{source} has type {key_type!r}, not 'service_account'. The plugin "
            f"authenticates AS a service account, so an authorized_user (end-user) "
            f"credential cannot mint the audience-scoped ID token the cloud-run channel "
            f"requires")
    if not key.get("client_email") or not key.get("private_key"):
        raise _az.CloudDatabaseError(
            f"{source} carries no 'client_email'/'private_key' — it does not look like a "
            f"key downloaded from 'gcloud iam service-accounts keys create'")
    return b64, str(key.get("client_email") or "")


def _warn_if_not_a_dbops_invoker(db: Session, log_job_id: str, *, client_email: str,
                                 channel: str, region: str = "") -> None:
    """Say so on the job when nothing — or the wrong thing — can call the DB-Ops service.

    Only the ``cloud-run`` channel has a front door to be refused at: the plugin mints an
    audience-scoped ID token and calls the DB-Ops service, which is deployed
    ``--no-allow-unauthenticated`` with ``roles/run.invoker`` granted to the named
    principals in ``clouddb_ps_gcp_dbops_invokers`` and nobody else. An identity missing
    from that list onboards perfectly and then 403s at the first rotation — a failure
    that reads like a plugin or a network problem and is neither.

    **Two cases, and the one this used to skip is the certain one.** It returned early
    on an empty list, reasoning that a list describing nothing cannot be checked
    against. But an empty list is not "unknown" when the dashboard deployed the service
    ITSELF: it is a service whose IAM policy names NOBODY, so the answer is known before
    any identity is compared. That silence is exactly what happened live on 2026-09-14 —
    a clean onboarding, and a Verify Functional Account refused with 403 and an empty
    body. So the empty case now warns whenever there is a deployed service to warn
    about, and does not when the audience came from the config key, where the bindings
    really are somewhere the dashboard cannot see.

    ``client_email`` is known only in ``SA:`` mode. ``ADC:``/``IMP:`` resolve the Resource
    Broker's own identity, which the dashboard cannot name — but "nobody at all" is still
    checkable, so those modes reach the first case and skip the second.
    """
    if channel != "cloud-run":
        return
    try:
        from . import clouddb_dbops_service
        members = {m.split(":", 1)[1].strip().lower()
                   for m in clouddb_dbops_service.invoker_members() if ":" in m}
    except Exception as exc:  # noqa: BLE001 — advisory only, never fatal
        _az.logger.warning("clouddb: could not read the DB-Ops invoker list: %s", exc)
        return
    # SEPARATE, and deliberately so: "is there a service the dashboard deployed" is a
    # second, independent fact, and failing to answer it must not swallow a warning
    # about an identity that CAN be checked against a list we already read.
    deployed = None
    try:
        if region:
            deployed = clouddb_dbops_service.find_for_region(db, region)
    except Exception as exc:  # noqa: BLE001 — advisory only, never fatal
        _az.logger.warning("clouddb: could not look up the %s DB-Ops service: %s",
                       region, exc)

    if not members:
        if deployed is None:
            return      # a BYO service: this list describes nothing about its policy
        _az.job_service.append_job_log(
            db, log_job_id,
            f"clouddb_ps_gcp_dbops_invokers is EMPTY and the {region} DB-Ops service "
            f"was deployed from it, so no principal holds roles/run.invoker on it and "
            f"EVERY credential action for this database — Verify Functional Account "
            f"included — will be refused by Cloud Run with 403 and an empty response "
            f"body, before the service runs. Set the invoker service accounts on the "
            f"Password Safe panel and use Sync invokers; the service does not need to "
            f"be redeployed.")
        return

    if not client_email or client_email.strip().lower() in members:
        return
    _az.job_service.append_job_log(
        db, log_job_id,
        f"{client_email} is not in clouddb_ps_gcp_dbops_invokers, and on the cloud-run "
        f"channel that is the identity Password Safe calls the DB-Ops service AS. Unless "
        f"it holds roles/run.invoker some other way, every rotation for this database "
        f"will be refused at the front door with 403. Add it on the Password Safe panel "
        f"and use Sync invokers.")


async def _gcp_sa_key_segment(db: Session, *, job_id: str, log_job_id: str,
                              auth_mode: str, channel: str,
                              region: str = "") -> str:
    """Segment 1 of the dbgcp functional-account password: the base64 service-account key.

    Only ``SA:`` has one. ``ADC:`` resolves the Resource Broker's own credentials and
    ``IMP:`` starts from those and impersonates, so both take ``-``.

    This used to be hardcoded ``-`` for every mode, which made ``SA`` a DEAD panel
    option: the dashboard minted ``SA:<login>`` against ``-:-:<password>`` and the plugin
    refused it inside ``ParseFunctionalAccount`` — before any network call — with "'SA:'
    requires the service-account JSON key in the first segment". Only ``create`` mode was
    ever affected, because ``reference`` mode composes the whole credential operator-side.
    But that is exactly the mode GCP SQL Server cannot use: segment 3 is the per-database
    login password the dashboard mints, so nobody can pre-create that account. ``SA`` +
    ``create`` is therefore the ONLY way to onboard Cloud SQL SQL Server from a broker
    with no GCP identity of its own — which is why this is a fix and not a removal.

    Two sources, in this order:

    1. ``clouddb_ps_gcp_sa_key``, a key an operator pasted on the panel. An explicit
       value always wins — it is the escape hatch for a rotation identity the dashboard
       has no rights over, and for an org that disables key creation outright.
    2. otherwise the dashboard MINTS one for ``clouddb_ps_gcp_rotator_service_account``,
       the rotation identity this feature already names everywhere else. This is the
       normal path, and it is a mint rather than a fetch because it has to be: GCP
       returns a key's private half exactly once, in the create response, so "use the
       rotator's existing key" is not an operation that exists. The choice is mint one
       or make a human paste one.

    A minted key is recorded on the provisioning job as ``ps_db_fa_sa_key_name`` BEFORE
    anything else is attempted, and deleted at teardown. It is a working credential for
    the account Password Safe rotates with, so an onboarding that fails three steps later
    must still leave a handle to it.
    """
    if auth_mode != "SA":
        return "-"
    raw = (_az._cfg("clouddb_ps_gcp_sa_key") or "").strip()
    if raw:
        b64, client_email = _normalise_gcp_sa_key(raw, source="clouddb_ps_gcp_sa_key")
        _warn_if_not_a_dbops_invoker(db, log_job_id, client_email=client_email,
                                     channel=channel, region=region)
        return b64
    rotator = (_az._cfg("clouddb_ps_gcp_rotator_service_account") or "").strip()
    if not rotator:
        raise _az.CloudDatabaseError(
            "the GCP identity mode is 'SA' but there is no service-account key to put in "
            "the functional account's first password segment: clouddb_ps_gcp_sa_key is "
            "blank and clouddb_ps_gcp_rotator_service_account names no account to mint "
            "one for. The account would be created as 'SA:<login>' with no key, and every "
            "credential action — Verify Functional Account included — would fail inside "
            "the plugin with \"'SA:' requires the service-account JSON key in the first "
            "segment\". Set the rotator service account on the Password Safe panel so the "
            "dashboard can mint a key for it, paste one into clouddb_ps_gcp_sa_key "
            "yourself, or set the identity mode to ADC/IMP so the broker's own "
            "credentials are used")
    from . import gcp_service
    try:
        resource_name, material = await gcp_service.mint_service_account_key(rotator)
    except Exception as exc:  # noqa: BLE001 — re-raised as this feature's own error
        raise _az.CloudDatabaseError(
            f"could not mint a service-account key for the rotation identity {rotator}, "
            f"which SA mode has to embed in the functional account: {exc}. Paste a key "
            f"into clouddb_ps_gcp_sa_key instead, or set the identity mode to ADC/IMP so "
            f"the broker's own credentials are used") from exc
    # Recorded BEFORE validation, not after: the key exists in GCP the moment that call
    # returned, and a malformed response would otherwise leave a live credential with
    # nothing anywhere recording how to delete it.
    #
    # A LIST, and appended to rather than replaced, because a retry can mint a second key
    # for the same database: onboarding that fails at the managed-system create leaves a
    # real functional account behind, and the retry's create resolves that DUPLICATE by
    # (platform, account name, display name) and returns it **without updating its
    # password** — so the account goes on using the FIRST key while the second is the one
    # just minted. Overwriting the name here would strand whichever key the account is
    # actually using, permanently. Teardown deletes every key in the list.
    prior = db.query(_az.Job).filter(_az.Job.id == job_id).first()
    recorded = _az._recorded_sa_key_names(prior.metadata_dict if prior is not None else {})
    _az._stash_on_job(db, job_id,
                  {"ps_db_fa_sa_key_names": recorded + [resource_name]})
    b64, client_email = _normalise_gcp_sa_key(
        material, source=f"the service-account key minted for {rotator}")
    _warn_if_not_a_dbops_invoker(db, log_job_id, client_email=client_email,
                                 channel=channel, region=region)
    _az.job_service.append_job_log(
        db, log_job_id,
        f"Minted a service-account key for {rotator} and embedded it in this database's "
        f"functional account — SA mode carries the key in the credential itself, because "
        f"the Resource Broker has no GCP identity of its own. It is deleted when this "
        f"database is deregistered or decommissioned, and nothing else holds a copy: GCP "
        f"returns a key's private half only at creation.")
    return b64


# ── Referenced functional-account name grammar ────────────────────────────────
#
# Every DB plugin parses its functional account POSITIONALLY, exactly the way it parses
# the managed-system address. All four "{engine} SSM Custom Plugin" v24.2.x actions open
# with the same three unguarded splits:
#
#   accountName.Split(':')[1]  -> the DB login the plugin exports as PGUSER
#   password.Split(':')[0..1]  -> the AWS access key pair (ignored in EC2 mode)
#   password.Split(':')[2]     -> that DB login's password
#
# so a functional account whose NAME carries no ':' fails EVERY action — Verify FA,
# Verify MA, Change FA, Change MA — with "Index was outside the bounds of the array",
# thrown inside the plugin long after onboarding reported success. Seen live 2026-08-27:
# a reference-mode account named 'psafe-clouddb-ssm' (a perfectly good IAM user name,
# and nothing else) onboarded green and then failed every credential action on the
# managed system it was attached to.
#
# "create" mode composes both fields itself (_dbssm_fa_fields above), so it cannot get
# this wrong. "reference" mode takes the operator's account as-is, which is exactly why
# the name is checked here — before Terraform runs, while the error can still name the
# field to fix. The PASSWORD cannot be checked: Password Safe never returns a functional
# account's password over the API, so its contract is stated in the error text instead.
_FA_NAME_SHAPES = {
    # label -> (format the plugin parses, prefixes it compares with EXACT case)
    "ssm":   ("<EC2|iamUserName>:<dbLogin>", ("EC2",)),
    "azure": ("<SP|MSI>:<dbLogin>", ("SP", "MSI")),
    "gcp":   ("<ADC|IMP|SA>:<dbLogin>", ("ADC", "IMP", "SA")),
}
_FA_PASSWORD_SHAPES = {
    "ssm": "<accessKeyId>:<secretAccessKey>:<dbLoginPassword>' (EC2 mode uses "
           "'x:x:<dbLoginPassword>')",
    "azure": "<clientId>:<clientSecret>:<dbLoginPassword>' (MSI mode uses "
             "'-:-:<dbLoginPassword>')",
    "gcp": "-:<impersonationTarget|->:<dbLoginPassword|->'",
}


def _validate_referenced_fa_name(account_name: str, *, label: str, config_key: str) -> None:
    """Raise CloudDatabaseError unless ``account_name`` is a name the plugin will parse.

    Grammar only, and only for the three DB plugin families — the PRA Vault platform
    takes a plain account name and is deliberately absent from ``_FA_NAME_SHAPES``.

    The DB login half is required for ``ssm``/``azure`` because the plugin exports it as
    the DB client's user: empty, ``psql``/``mysql``/``sqlcmd`` silently falls back to the
    jump host's OS user and the rotation fails as an authentication error somewhere far
    from its cause. GCP's IAM-auth channels legitimately carry no DB login, so only the
    delimiter and the mode prefix are required there."""
    shape = _FA_NAME_SHAPES.get(label)
    if not shape:
        return
    fmt, exact_prefixes = shape
    name = (account_name or "").strip()
    prefix, sep, db_login = name.partition(":")
    if not sep or not prefix or (not db_login.strip() and label != "gcp"):
        raise _az.CloudDatabaseError(
            f"Password Safe functional account {name!r} is not a name the {label} "
            f"database plugin can parse: it must be '{fmt}'. The plugin reads the DB "
            f"login as accountName.Split(':')[1] with no bounds check, so this account "
            f"fails every credential action — Verify Functional Account included — with "
            f"\"Index was outside the bounds of the array\". Rename the account in "
            f"BeyondInsight (its password must be "
            f"'{_FA_PASSWORD_SHAPES.get(label, '<part1>:<part2>:<dbLoginPassword>')}), "
            f"or point {config_key} at one that already has the right shape.")
    for want in exact_prefixes:
        if prefix != want and prefix.upper() == want.upper():
            raise _az.CloudDatabaseError(
                f"Password Safe functional account {name!r} spells its mode prefix "
                f"{prefix!r}, but the {label} database plugin compares it to {want!r} "
                f"with exact case. {prefix!r} therefore selects a DIFFERENT mode "
                f"silently — no error, just the wrong credential — so rename the "
                f"account to {want}:{db_login} (or set {config_key} to an account that "
                f"spells the prefix correctly).")


async def _resolve_db_functional_account(*, mode: str, config_key: str, platform_id: int,
                                         platform_tokens: tuple, label: str,
                                         create: dict) -> tuple:
    """Resolve the functional account to onboard against ->
    ``(functional_account_id, platform_id, owned)``.

    ``mode`` is passed in rather than read here, because the two accounts this resolves
    do not share one: the DB account's mode is per-engine (see :func:`_ps_fa_mode`),
    while the PRA Vault account belongs to the appliance and has no engine at all.
    Reading a per-engine key in here would silently make the Vault account follow SQL
    Server's answer.

    ``reference`` mode RESOLVES an account the operator created in BeyondInsight,
    exactly as ``ps_vm_hook.register`` and ``ps_k8s_token_service`` do -- the account is
    never created and never deleted, and the managed system takes ITS platform, because
    the functional account is the thing that binds the plugin. ``owned`` comes back
    False, and the caller must not stash an id the decommission path would then delete.

    ``create`` mode mints one per database from ``create`` (the credential material off
    the settings panel) and ``owned`` is True.

    ``platform_id`` is therefore only consulted in ``create`` mode; callers pass 0 in
    ``reference`` mode rather than resolving a platform name they will not use.

    A misconfigured name raises. The caller's onboarding block is best-effort, so the
    raise only warns and leaves the job green -- hence the ``logger.error``, which is
    the one durable, greppable trace of an operator error that produced no artifacts.
    """
    from . import ps_api_service, ps_vm_hook
    if (mode or "").strip().lower() != _FA_MODE_REFERENCE:
        fa_id = await ps_api_service.create_functional_account_on_platform(
            platform_id=platform_id, **create)
        return int(fa_id), int(platform_id), True

    name = _az._cfg(config_key)
    if not name:
        _az.logger.error("clouddb: functional-account mode is %r but %s is blank -- no %s "
                     "functional account to onboard against",
                     _FA_MODE_REFERENCE, config_key, label)
        raise _az.CloudDatabaseError(
            f"the functional-account mode for this database is {_FA_MODE_REFERENCE!r} "
            f"but no {label} functional account is configured -- set {config_key} to the "
            f"name of the account you created in Password Safe, or switch the mode back "
            f"to 'create' to have the dashboard mint one per database. The mode comes "
            f"from clouddb_ps_functional_account_mode_<engine> if that is set, otherwise "
            f"clouddb_ps_functional_account_mode")
    fa = await ps_api_service.get_functional_account(name)
    pname = fa.get("platform_name") or ""
    if not ps_vm_hook._platform_name_ok(pname, *platform_tokens):
        _az.logger.error("clouddb: %s functional account %r is on platform %r, not a %r "
                     "platform (%s)", label, name, pname, " ".join(platform_tokens), config_key)
        raise _az.CloudDatabaseError(
            f"functional account {name!r} is on platform {pname!r}, not a "
            f"{' '.join(platform_tokens)!r} platform -- the managed system would land on "
            f"the wrong platform. Point {config_key} at the functional account you "
            f"created on your {label} plugin platform.")
    # The platform check above proves the account is attached to the right PLUGIN; this
    # proves the plugin can actually parse it. Both are needed, and only this one catches
    # the failure that survives onboarding: a name with no ':' registers fine and then
    # fails every credential action from inside the plugin (see _FA_NAME_SHAPES).
    _validate_referenced_fa_name(fa.get("account_name") or "",
                                 label=label, config_key=config_key)
    _az.logger.info("clouddb: using operator-created %s functional account %r "
                "(id=%s name=%r platform=%r) -- not created here, not deleted on "
                "decommission", label, name, fa["id"], fa.get("account_name"), pname)
    return int(fa["id"]), int(fa["platform_id"]), False

async def _admit_instance_to_dbops(db: Session, *, row: CloudDatabase,
                                   log_job_id: str, conn_name: str) -> None:
    """Add this instance to the region's DB-Ops allowlist, in place.

    Applied INLINE rather than queued, for the same reason the adapter pairing drives
    its deploy apply inline: the managed system this onboarding is about to create is
    unusable until the service will act on the instance, and two jobs that must happen
    in order are one job.

    Non-fatal on failure, and deliberately so. The service may be an operator's own
    (the config-key audience), in which case there is nothing here to update and
    nothing wrong; or the update may fail for a reason that has no bearing on whether
    the managed system is correct. What must not happen is silence — the remedy goes
    on the job log, because a failed job shows ``error_message`` and nothing else.
    """
    try:
        from . import clouddb_dbops_service, cloud_function_service

        if clouddb_dbops_service.find_for_region(db, row.region or "") is None:
            return      # a BYO service: its allowlist is not ours to manage
        result = clouddb_dbops_service.refresh_allowlist(
            db, region=row.region or "", created_by="clouddb-ps-onboarding")
        if not result.get("changed"):
            return
        await cloud_function_service.run_update_apply(
            db, fn_id=result["fn_id"], job_id=result["job_id"],
            tf_variables=result["tf_variables"])
        _az.job_service.append_job_log(
            db, log_job_id, f"Admitted {conn_name} to the DB-Ops service allowlist.")
    except Exception as exc:
        _az.logger.warning("clouddb: dbops allowlist update failed for %s: %s", row.id, exc)
        _az.job_service.append_job_log(
            db, log_job_id,
            f"Could not add {conn_name} to the {row.region} DB-Ops service's allowed "
            f"instances ({exc}). Rotations for this database will be refused by the "
            f"service until you redeploy it from Settings → Password Safe, or add the "
            f"instance to FN_DBOPS_ALLOWED_INSTANCES on the function.")


# Engines onboarded on Password Safe's NATIVE platform for the engine (asset ->
# database -> managed system), rather than a cloud-transport custom plugin. Password
# Safe reaches the listener itself, through the Resource Broker serving the asset's
# workgroup — which the operator provides (clouddb_ps_native_workgroup).
_PS_NATIVE_ENGINES = ("oracle",)
_PS_NATIVE_PLATFORM_DEFAULTS = {"oracle": "Oracle"}


def _ps_native_workgroup_name() -> str:
    return (_az._cfg("clouddb_ps_native_workgroup") or _az._cfg("clouddb_ps_workgroup")
            or _az._cfg("passwordsafe_workgroup"))


async def _resolve_host_ip(host: str) -> str:
    """The IPv4 address an endpoint name resolves to. A native asset REQUIRES one, and
    an RDS endpoint's name resolves to the instance's private address even from outside
    its VPC. Refuses rather than guessing: a placeholder IP on a native asset is an
    address Password Safe would actually try."""
    import asyncio
    import ipaddress
    import socket
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(
            host, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise _az.CloudDatabaseError(
            f"could not resolve {host!r} to an IP address for the Password Safe asset: "
            f"{exc}") from exc
    if not infos:
        raise _az.CloudDatabaseError(f"{host!r} resolved to no IPv4 address")
    return infos[0][4][0]


async def _register_ps_native_db(db: Session, *, row: CloudDatabase, name: str,
                                 engine: str, ctx: dict, stash: dict,
                                 log_job_id: str) -> tuple:
    """Register the database on Password Safe's native ``engine`` platform and return
    ``(registration, fa_mode)``.

    The functional account is the database's admin — the RDS master user, which holds
    the privileges Password Safe's Oracle platform needs to verify the account. In
    "create" mode the dashboard mints it on the native platform per database; in
    "reference" mode the operator's own account is used (clouddb_ps_functional_account_
    native_<engine>) and must sit on that platform. The managed account is the
    dashboard's dedicated user, which rotates itself (use_own_credentials), so the
    functional account never alters anyone else."""
    from . import ps_api_service, ps_resource_service
    fa_mode = _az._ps_fa_mode(engine, row.cloud)
    platform_name = (_az._cfg(f"clouddb_ps_platform_native_{engine}")
                     or _PS_NATIVE_PLATFORM_DEFAULTS[engine])
    platform_id = await ps_api_service.get_platform_id(platform_name)
    admin_password = ""
    if fa_mode != _FA_MODE_REFERENCE:
        admin_password = _az.config_service.get(f"clouddb/{row.id}/admin") or ""
        if not admin_password:
            raise _az.CloudDatabaseError(
                "no admin credential is stored for this database, so there is nothing to "
                "mint the Password Safe functional account from")
    fa_id, fa_platform_id, fa_owned = await _resolve_db_functional_account(
        mode=fa_mode, config_key=f"clouddb_ps_functional_account_native_{engine}",
        platform_id=platform_id, platform_tokens=(platform_name.lower(),),
        label=platform_name,
        create={"account_name": ctx["admin_username"],
                "display_name": f"{name}-{engine}-fa", "password": admin_password,
                "description": f"Cloud-DB functional account for dashboard database "
                               f"{name} (db_id={row.id})"})
    stash["ps_db_functional_account_id" if fa_owned
          else "ps_db_functional_account_ref"] = fa_id
    workgroup_id = await ps_api_service.get_workgroup_id(_ps_native_workgroup_name())
    ip = await _resolve_host_ip(row.private_host)
    _az.job_service.append_job_log(
        db, log_job_id,
        f"Password Safe: onboarding on the native {platform_name} platform in workgroup "
        f"{_ps_native_workgroup_name()!r} — its Resource Broker must reach "
        f"{row.private_host}:{ctx['port']} for verification and rotation to work.")
    reg = await ps_resource_service.register_native_database(
        name=f"{name}-db", workgroup_id=workgroup_id, host_name=row.private_host,
        ip_address=ip, port=ctx["port"], platform_id=fa_platform_id,
        instance_name=ctx["db_name"], functional_account_id=fa_id,
        managed_account_name=ctx["managed_user"], managed_password=ctx["managed_pw"])
    return reg, fa_mode


async def _onboard_ps_managed_systems(db: Session, *, row: CloudDatabase, job_id: str,
                                      engine: str, tf_variables: dict, ctx: dict,
                                      log_job_id: Optional[str] = None) -> None:
    """Onboard the DB into Password Safe: a managed system + managed account on the
    cloud-specific DB plugin platform — AWS "{engine} SSM Custom Plugin" (functional
    account = "<EC2|IAM>:<dbAdmin>" packing the AWS SSM credential and the DB admin
    password), Azure "{engine} Azure Run Command Plugin"
    (functional account = the Azure SP + the privileged DB admin login) or GCP
    "GCP Cloud SQL {engine}" (functional account = a GCP identity and, under IAM
    database authentication, no database password at all) — and, when a
    PRA Vault account exists for this DB, a managed system + managed account on the
    "PRA Vault Username Password" platform so Password Safe propagates rotations into
    the vaulted credential the tunnel injects. Ids + teardown state are stashed on the
    provisioning job's metadata the moment each half exists, so whatever a part-way
    failure created is still tracked for teardown. Failures propagate to the caller.

    ``job_id`` is where the ids are STASHED — always the provisioning job, because that
    is the single place :func:`run_decommission` looks for them. ``log_job_id`` is where
    the operator-facing lines GO, and defaults to the same job. The two are only
    different on the post-hoc registration path, where they must be: the operator is
    watching the registration job, and its remedies (the functional account's login
    statement, a refused DB-Ops allowlist update) belong on the job they are watching."""
    from . import ps_api_service, ps_resource_service
    log_job_id = log_job_id or job_id
    name = tf_variables.get("identifier") or f"clouddb-{row.id[:8]}"
    workgroup_id = await ps_api_service.get_workgroup_id(
        _az._cfg("clouddb_ps_workgroup") or _az._cfg("passwordsafe_workgroup"))
    stash: dict = {
        "ps_db_managed_user": ctx["managed_user"],
        "ps_db_jump_host_id": ctx.get("jump_host_id") or ctx.get("jump_vm_name"),
        "ps_db_region": ctx["region"],
        "ps_db_admin_username": ctx["admin_username"],
        "ps_db_client_image": ctx.get("client_image", ""),
        "ps_db_name": ctx["db_name"],
        # Only the data-api + SQL Server path stages one, and only when the DASHBOARD
        # staged it — an operator-supplied clouddb_ps_gcp_fa_secret_version is shared by
        # every database on that channel and is not ours to delete. Recorded so teardown
        # can remove it: it holds a real database password, and a decommission that left
        # it behind would park that credential in Secret Manager for good.
        "ps_db_fa_sm_resource": (_az._fa_secret_resource_name(row.id)
                                 if ctx.get("fa_secret_version")
                                 and not _az._fa_secret_version_configured() else ""),
        "ps_db_fa_sm_project": ctx.get("project", ""),
        # The login Password Safe's functional account signs in AS. Recorded for the
        # operator reading a job back, and because the deregister path has to be able to
        # NAME what it left behind on the instance. A context key rather than a teardown
        # step: nothing is deleted remotely (see run_ps_register's deregister branch for
        # why the principals this onboarding creates outlive it).
        "ps_db_fa_db_user": ctx.get("fa_db_user", ""),
    }

    if engine in _PS_NATIVE_ENGINES:
        # Password Safe's OWN platform for the engine: no plugin, no transport, no
        # packed address. The workgroup's Resource Broker connects to the listener.
        reg, fa_mode = await _register_ps_native_db(
            db, row=row, name=name, engine=engine, ctx=ctx, stash=stash,
            log_job_id=log_job_id)
        _record_ps_db_registration(db, row, job_id, stash, reg)
        await _onboard_ps_pravault(db, row=row, job_id=job_id, name=name,
                                   workgroup_id=workgroup_id, fa_mode=fa_mode, stash=stash)
        return

    # ── DB managed system (cloud-specific custom plugin) ──
    # Per-engine: SQL Server on Cloud SQL has no IAM database authentication, so it runs
    # on cloud-run and its functional account carries THIS database's login — which one
    # shared operator-owned account cannot do. PostgreSQL and MySQL on the same cloud
    # want the opposite. See _ps_fa_mode.
    fa_mode = _az._ps_fa_mode(engine, row.cloud)
    if row.cloud == "gcp":
        # "GCP Cloud SQL {engine}" on the data-api channel. No jump host, no broker
        # cert, no RSA key pair: the plugin reaches the private-IP instance through the
        # Cloud SQL Data API. Under IAM database authentication the functional account
        # has NO database password — the composite's third segment is "-" — so unlike
        # Azure nothing per-database is packed into it, which is why one operator-owned
        # account per engine ("reference" mode) is the natural fit here.
        db_platform_id = 0 if fa_mode == _FA_MODE_REFERENCE else (
            await ps_api_service.get_platform_id(_az._cfg(f"clouddb_ps_platform_gcp_{engine}")))
        fa_label, db_method = "gcp", "dbgcp"
        fa_key = f"clouddb_ps_functional_account_gcp_{engine}"
        fa_tokens = ("gcp", "cloud sql")
        channel = ctx.get("channel") or _az._gcp_channel(engine)
        # "reference" on cloud-run is legal and supported, but it is the one GCP
        # combination where the operator owes the database something per INSTANCE — the
        # channel opens a real connection, so the referenced account's login has to
        # exist on THIS instance with the password Password Safe holds for it. Say so
        # here, because the alternative reads as a rotation that simply does not work:
        # onboarding is green, and the first action fails as a login failure.
        if channel == "cloud-run" and fa_mode == _FA_MODE_REFERENCE:
            # Name the key that exists on the panel. The cloud+engine rung is declared
            # for gcp+sqlserver alone, so a forced-channel postgres/mysql onboarding is
            # pointed at the per-engine key instead of a control nobody can find.
            mode_key = ("clouddb_ps_functional_account_mode_gcp_sqlserver"
                        if engine == "sqlserver"
                        else f"clouddb_ps_functional_account_mode_{engine}")
            _az.job_service.append_job_log(
                db, log_job_id,
                f"This database onboards on the cloud-run channel in 'reference' mode, "
                f"so Password Safe's functional account must already have a login on "
                f"THIS instance whose password matches the third ':'-segment of that "
                f"account's password — which the dashboard cannot create, because "
                f"Password Safe never returns a functional account's password. Set "
                f"{mode_key}=create to have the dashboard mint a dedicated login per "
                f"database instead.")
        fa_username = fa_password = ""
        if fa_mode != _FA_MODE_REFERENCE:
            auth_mode = (_az._cfg("clouddb_ps_gcp_auth_mode") or "ADC").upper()
            # On data-api the database user is the IAM principal name the DATABASE
            # stored, read back from the catalog rather than derived (see
            # _observed_iam_db_user); on cloud-run it is a real login, because SQL Server
            # has no IAM database authentication.
            fa_username = f"{auth_mode}:{ctx.get('fa_db_user') or ''}"
            impersonate = (_az._cfg("clouddb_ps_gcp_impersonate_target")
                           if auth_mode == "IMP" else "")
            sa_key = await _gcp_sa_key_segment(
                db, job_id=job_id, log_job_id=log_job_id,
                auth_mode=auth_mode, channel=channel, region=row.region or "")
            if auth_mode != "SA":
                # ADC and IMP resolve the Resource Broker's OWN identity, which the
                # dashboard cannot name — so _gcp_sa_key_segment returns "-" without
                # ever reaching the invoker check, and these two modes used to onboard
                # against a service nobody could call with nothing said. "Nobody at
                # all" needs no identity to check against, so it is checked here.
                _warn_if_not_a_dbops_invoker(db, log_job_id, client_email="",
                                             channel=channel, region=row.region or "")
            # Segment 1 is the base64 service-account key, and only SA: mode has one
            # — see _gcp_sa_key_segment, including why SA is the only mode open to a
            # broker that has no GCP identity of its own. Segment
            # 2 is the impersonation target. Segment 3 is the database password:
            # absent under IAM auth, but REQUIRED on cloud-run. In "create" mode on SQL
            # Server that is the dedicated login the dashboard minted for this database
            # (never the built-in admin); on a forced-channel postgres/mysql onboarding,
            # which mints nothing, it falls back to the admin credential.
            fa_db_password = "-"
            if channel == "cloud-run":
                # ctx first: where the dashboard minted a dedicated login (SQL Server,
                # see _create_db_managed_user_gcp step 3) that is the ONLY correct
                # answer, and reading the config store instead would hand Password Safe
                # the built-in admin's credential for a login that does not use it.
                # The admin fallback still serves a forced-channel postgres/mysql
                # cloud-run onboarding, which mints nothing.
                fa_db_password = (ctx.get("fa_db_password")
                                  # get_fresh, not get: on the post-hoc register path
                                  # tf_variables is secret-stripped (see provision), so
                                  # the config store is the only source, and plain
                                  # get's 5-second cache answers "" for a row that is
                                  # certainly in app_config.
                                  or _az.config_service.get_fresh(f"clouddb/{row.id}/admin")
                                  or tf_variables.get("master_password") or "")
                # An empty third segment is the failure that SURVIVES onboarding: the
                # composite becomes "-:-:-", register_managed_system succeeds, the job
                # goes GREEN, and every credential action then fails against a
                # functional account that authenticates to nothing. Seen as a live
                # hazard on the post-hoc register path, where tf_variables carries no
                # master_password at all. Refuse it here, where the message can still
                # name the credential that is missing.
                if not fa_db_password:
                    raise _az.CloudDatabaseError(
                        f"no database password is available for the cloud-run "
                        f"functional account on {name!r}: neither this onboarding's "
                        f"minted login nor clouddb/{row.id}/admin holds one. Registering "
                        f"anyway would create a managed system whose functional account "
                        f"authenticates to nothing, and it would report success")
                # The composite is ':'-delimited and the plugin splits it BEFORE it
                # looks at anything, so a ':' in the password mis-splits every action —
                # the same hazard _dbssm_fa_fields guards on AWS. generate_password's
                # charset cannot produce one; the built-in admin's credential is minted
                # by the same generator, but it is checked rather than assumed because
                # an imported or hand-edited row need not be.
                if ":" in fa_db_password:
                    raise _az.CloudDatabaseError(
                        f"the database password for the cloud-run functional account on "
                        f"{name!r} contains ':', the dbgcp plugin's functional-account "
                        f"field delimiter — the credential would mis-split at every "
                        f"verify/change action")
            fa_password = f"{sa_key}:{impersonate or '-'}:{fa_db_password}"
            if auth_mode == "SA":
                # Operator-facing because it is not recoverable from the UI: passwords are
                # write-only in Password Safe and FunctionalAccounts has no update
                # endpoint, so a write-back the plugin refuses on length cannot be undone
                # by re-saving — the account has to be deleted and recreated.
                _az.job_service.append_job_log(
                    db, log_job_id,
                    f"The functional account embeds the service-account key, so its "
                    f"password is {len(fa_password)} characters. Leave the account's own "
                    f"password management OFF: the plugin refuses a write-back over "
                    f"1000 characters, and a rotation of it cannot be undone from the "
                    f"UI.")
        # Address: channel;project:region:instance;dbName;audience;ssl[;key=value]
        conn_name = f"{ctx['project']}:{row.region}:{row.instance_id}"
        if channel == "cloud-run":
            # Field 4 is the Cloud Run service's audience, used verbatim as both the
            # request target and the token audience. When the dashboard deployed the
            # service the audience simply IS its URL — a custom audience exists to
            # DECOUPLE those two, and there is nothing here to decouple. The URL is
            # stable across revisions on Cloud Run v2; what can change it is recreating
            # the service, and the dashboard now owns that and re-stamps rather than
            # leaving an operator to find out at the next rotation.
            ssl_flag = ("sslTRUE" if _az.config_service.get_bool("clouddb_ps_gcp_dbops_ssl", True)
                        else "sslFALSE")
            addr = [channel, conn_name, ctx["db_name"] or "",
                    _az._dbops_audience(row, db), ssl_flag]
            # The DB-Ops service refuses an instance it was not told about
            # (FN_DBOPS_ALLOWED_INSTANCES fails closed), so admit this one BEFORE the
            # managed system exists. Doing it after would register a system whose very
            # first rotation is refused by our own service — a failure that reads like
            # a permissions problem and is not.
            await _admit_instance_to_dbops(db, row=row, log_job_id=log_job_id,
                                           conn_name=conn_name)
        else:
            # Both control-plane fields are "-": the Cloud SQL APIs are always TLS and
            # never open a database connection, and the plugin rejects a value in either
            # rather than letting anyone believe they disabled something.
            #
            # MySQL names information_schema rather than the application catalog. The
            # rotation grant is GLOBAL (CREATE USER ON *.*) and confers no rights on any
            # schema, so a MySQL connection that opens the application database as its
            # default fails before running anything:
            #   Error 1044 (42000): Access denied for user '<fa>'@'%' to database '<db>'
            # The alternative — granting the rotation identity SELECT on the application
            # database — would buy a working connection with read access to customer
            # data, destroying the property that a compromised rotation identity can
            # change passwords and nothing else. information_schema is readable by every
            # principal, and ALTER USER is schema-independent, so nothing is lost.
            # Postgres needs none of this: it grants CONNECT to PUBLIC by default.
            #
            # What this does NOT fix is Discovery. MySQL permits fully-qualified
            # cross-database reads, so "SELECT ... FROM mysql.user" works from any
            # default database — the blocker there is purely the missing SELECT grant
            # (see _fa_discovery_grant_statement), never field 3. If Discovery comes
            # back empty or 1142, do not come and change this line.
            control_db = ("information_schema" if engine == "mysql"
                          else ctx["db_name"] or "")
            addr = [channel, conn_name, control_db, "-", "-"]
            # How the Data API authenticates the DATABASE session, and the two options
            # are alternatives rather than a pair. `iam=true` mints an OAuth token per
            # connection; `fasecret=` names the Secret Manager version holding the
            # functional account's password. SQL Server has no IAM database
            # authentication at all — the plugin REJECTS `iam=` on it — so it takes the
            # second, and this used to append `iam=true` unconditionally and emit
            # `fasecret=` nowhere, which made a forced data-api SQL Server address
            # unparseable in both directions at once.
            if ctx.get("iam_db_auth", _iam_db_auth(engine, channel)):
                addr.append("iam=true")
            else:
                addr.append(f"fasecret={ctx.get('fa_secret_version') or ''}")
        if engine == "mysql":
            # The plugin deliberately REFUSES to default a MySQL host qualifier, because
            # app@% and app@10.0.0.5 are different accounts and rotating the wrong row
            # rotates the wrong account silently. We created '<user>'@'%', so say so.
            addr.append(f"host={ctx.get('managed_user_host') or '%'}")
        dns_name = ";".join(addr)
    elif row.cloud == "azure":
        # "{engine} Azure Run Command Plugin". In "create" mode the functional account
        # bundles the Azure control-plane SP with a privileged DB login (the minted
        # admin), which rotates the dedicated managed user; in "reference" mode the
        # operator's own account carries whatever the plugin needs, so none of that
        # credential material is read here. Address is eight ;-separated fields.
        db_platform_id = 0 if fa_mode == _FA_MODE_REFERENCE else (
            await ps_api_service.get_platform_id(_az._cfg(f"clouddb_ps_platform_azure_{engine}")))
        fa_label, db_method = "azure", "dbazure"
        fa_key = f"clouddb_ps_functional_account_azure_{engine}"
        fa_tokens = ("azure", "run command")
        fa_username = fa_password = ""
        if fa_mode != _FA_MODE_REFERENCE:
            auth_mode = (_az._cfg("clouddb_ps_azure_auth_mode") or "SP").upper()
            admin_password = _az.config_service.get(f"clouddb/{row.id}/admin") or ""
            fa_username = f"{auth_mode}:{ctx['admin_username']}"
            if auth_mode == "MSI":
                fa_password = f"-:-:{admin_password}"
            else:
                client_id = _az._cfg("clouddb_ps_azure_sp_client_id") or _az._cfg("azure_client_id")
                client_secret = (_az._cfg("clouddb_ps_azure_sp_client_secret")
                                 or _az._cfg("azure_client_secret"))
                fa_password = f"{client_id}:{client_secret}:{admin_password}"
        ssl_flag = "sslTRUE" if _az.config_service.get_bool("clouddb_ps_azure_ssl", True) else "sslFALSE"
        # Address: vmName;resourceGroup;subscriptionId;tenantId;dbHost;dbName;certPath;ssl
        dns_name = ";".join([
            ctx["jump_vm_name"], ctx["resource_group"], _az._cfg("azure_subscription_id"),
            _az._cfg("azure_tenant_id"), row.private_host, ctx["db_name"] or "",
            _az._cfg("clouddb_ps_azure_cert_path"), ssl_flag])
    else:
        # "{engine} SSM Custom Plugin" (vendor v24.2.x). The plugin indexes ';'-packed
        # host fields at fixed per-engine positions — mssql has NO database segment and
        # mysql alone carries a trailing ssl flag; ps_resource_service holds the full
        # grammar and validates the composed address at registration. In "create" mode
        # the functional account is "<EC2|IAM>:<dbAdminUser>" over the always-three-part
        # "<akid>:<secret>:<dbAdminPassword>": the AWS pair is the SSM transport
        # credential (or two ignored-but-required placeholders in EC2 mode), and the DB
        # admin credential rides part 3 — Verify FA logs into the database with it, and
        # the via-functional-account change works because the RDS master user IS
        # privileged. In "reference" mode the operator's own account carries all of
        # that, so none of the credential material is read here.
        db_platform_id = 0 if fa_mode == _FA_MODE_REFERENCE else (
            await ps_api_service.get_platform_id(_az._cfg(f"clouddb_ps_platform_{engine}")))
        fa_label, db_method = "ssm", "dbssm"
        fa_key = f"clouddb_ps_functional_account_{engine}"
        fa_tokens = ("ssm",)
        fa_username = fa_password = ""
        if fa_mode != _FA_MODE_REFERENCE:
            admin_password = (_az.config_service.get(f"clouddb/{row.id}/admin")
                              or tf_variables.get("master_password") or "")
            if not admin_password:
                _az.logger.warning(
                    "clouddb: no admin credential available for db_id=%s — the SSM "
                    "functional account's dbAdminPassword segment will be empty, so "
                    "Verify Functional Account and rotation will fail until it is "
                    "corrected in Password Safe", row.id)
            fa_username, fa_password = _dbssm_fa_fields(
                admin_user=ctx["admin_username"], admin_password=admin_password,
                access_key_id=_az._cfg("clouddb_ps_ssm_access_key_id"),
                secret_access_key=_az._cfg("clouddb_ps_ssm_secret_access_key"))
        cert_path = _az._cfg("clouddb_ps_ssm_public_key_path")
        if not cert_path:
            raise _az.CloudDatabaseError(
                "clouddb_ps_ssm_public_key_path is blank — it is packed into the "
                "managed-system address as the plugin's certPath segment (the RSA "
                "public certificate path on the Resource Broker host), and an empty "
                "positional field fails inside the plugin at the first rotation "
                "rather than here")
        # Per-engine address (grammar + rationale in ps_resource_service):
        #   sqlserver: instanceId;region;dbEndpoint;certPath;assumeRole
        #   postgres:  instanceId;region;dbEndpoint;databaseName;certPath;assumeRole
        #   mysql:     …;databaseName;certPath;assumeRole;sslTRUE|sslFALSE
        addr = [ctx["jump_host_id"], ctx["region"], row.private_host]
        if engine != "sqlserver":
            # The psql/mysql actions connect to this catalog; mssql has no segment for
            # it (its actions always land in master). connection_db_name can be blank
            # on an old un-backfilled row, so fall back to a catalog every RDS instance
            # of the engine is guaranteed to have.
            addr.append(ctx["db_name"] or ("postgres" if engine == "postgres" else "mysql"))
        addr += [cert_path, _dbssm_assume_role()]
        if engine == "mysql":
            addr.append("sslTRUE" if _az.config_service.get_bool("clouddb_ps_ssm_ssl", True)
                        else "sslFALSE")
        dns_name = ";".join(addr)
    db_fa_id, db_platform_id, db_fa_owned = await _resolve_db_functional_account(
        mode=fa_mode,
        config_key=fa_key, platform_id=db_platform_id, platform_tokens=fa_tokens,
        label=fa_label, create={
            "account_name": fa_username, "display_name": f"{name}-{fa_label}-fa",
            "password": fa_password,
            "description": f"Cloud-DB functional account for dashboard database {name} (db_id={row.id})"})
    # Only an account WE minted may be deleted at decommission. The teardown loop is
    # driven purely by the PRESENCE of "ps_db_functional_account_id", so a referenced
    # (operator-owned) account goes under a key that loop never reads.
    stash["ps_db_functional_account_id" if db_fa_owned
          else "ps_db_functional_account_ref"] = db_fa_id
    # Self-rotation ("change password using own credentials") is a CLOUD-RUN action:
    # it needs to log in AS the managed account, which only that channel can do. The
    # control-plane channels authenticate as the caller and refuse it at pre-flight,
    # before any network call. clouddb_ps_self_rotation is one global flag that AWS/Azure
    # "reference" mode REQUIRES, so on GCP it has to be honoured per channel rather than
    # inherited wholesale — otherwise turning it on for AWS breaks every GCP data-api
    # rotation. On data-api the functional account is granted rights over the managed
    # principal instead.
    self_rotate = _az.config_service.get_bool("clouddb_ps_self_rotation", False)
    if db_method == "dbgcp" and self_rotate and (
            (ctx.get("channel") or _az._gcp_channel(engine)) != "cloud-run"):
        _az.logger.info("clouddb: not emitting use_own_credentials for db_id=%s — self-"
                    "rotation needs the cloud-run channel and this managed system is on "
                    "%s, which refuses it at pre-flight; the functional account rotates "
                    "the managed user instead", row.id, _az._gcp_channel(engine))
        self_rotate = False
    # What the dashboard cannot do to the database itself, named on the job. Keyed off
    # the REFERENCED account's login half, so "create" mode (whose account signs in as
    # the minted admin) and GCP's IAM-auth accounts (which have no login half) report
    # nothing.
    #
    # The grant is reported here for every cloud EXCEPT gcp, whose data-api path applies
    # it itself and reports only on failure — see _apply_fa_grant_gcp above. Do not
    # "unify" those two: one is a fallback for a statement that was attempted, this one
    # is for a statement nobody can attempt. Self-rotation needs no grant at all, since
    # the managed account alters itself.
    fa_db_login = _fa_db_login(mode=fa_mode, fa_key=fa_key)
    if fa_db_login:
        _az._report_fa_db_prereqs(
            db, log_job_id, engine=engine, fa_db_login=fa_db_login,
            managed_user=ctx["managed_user"],
            managed_host=ctx.get("managed_user_host") or "%",
            report_grant=(db_method != "dbgcp") and not self_rotate)
    reg = await ps_resource_service.register_managed_system(
        name=f"{name}-db", host_name=row.private_host,
        # ip_address is deliberately NOT passed: register_managed_system owns the
        # per-plugin fill, which is the 127.0.0.1 placeholder for every DB plugin.
        # Password Safe refuses a create with no ip ("The field 'IPAddress' is
        # required.") and equally refuses one that is not an IP ("Bad IP value"), so
        # the packed address rides DnsName alone.
        port=ctx["port"], functional_account_id=db_fa_id, platform_id=db_platform_id,
        workgroup_id=workgroup_id, managed_account_name=ctx["managed_user"],
        method=db_method, dns_name=dns_name,
        use_own_credentials=self_rotate)
    _record_ps_db_registration(db, row, job_id, stash, reg)
    await _onboard_ps_pravault(db, row=row, job_id=job_id, name=name,
                               workgroup_id=workgroup_id, fa_mode=fa_mode, stash=stash)


def _record_ps_db_registration(db: Session, row: CloudDatabase, job_id: str,
                               stash: dict, reg: dict) -> None:
    """Record the DB managed system + account a registration just created — on the
    provisioning job's metadata AND the row — the moment they exist. Shared by the
    plugin and native paths, so teardown and the page's "onboarded" badge read the
    same keys whichever created them."""
    stash["ps_db_registration_tf_state"] = reg.get("tf_state_json")
    stash["ps_db_system_id"] = reg.get("managed_system_id")
    stash["ps_db_account_id"] = reg.get("managed_account_id")
    # Commit what exists NOW, before the PRA Vault half is attempted. Everything used to
    # be written in one go at the end, so a PRA Vault failure — which the caller treats
    # as non-fatal — left a real managed system and a real functional account in the
    # customer's Password Safe with nothing recorded to tear them down. The row columns
    # ride the same commit as the metadata stash they mirror, so the page's "onboarded"
    # badge cannot disagree with what teardown will find.
    row.ps_managed_system_id = str(reg.get("managed_system_id") or "") or None
    row.ps_managed_account_id = str(reg.get("managed_account_id") or "") or None
    _az._stash_on_job(db, job_id, stash)
    _az.logger.info("clouddb: onboarded DB managed system db_id=%s system_id=%s account_id=%s",
                row.id, reg.get("managed_system_id"), reg.get("managed_account_id"))


async def _onboard_ps_pravault(db: Session, *, row: CloudDatabase, job_id: str,
                               name: str, workgroup_id, fa_mode: str, stash: dict) -> None:
    """The second half of DB onboarding: a "PRA Vault Username Password" managed system
    over the vaulted credential the tunnel injects, so Password Safe propagates each
    rotation into it — only when the tunnel minted a vault account. Shared by the plugin
    and native paths; stashes on ``job_id`` like the DB half."""
    from . import ps_api_service, ps_resource_service
    # ── PRA Vault managed system (pravault) — only if the tunnel minted a vault account ──
    job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
    vault_account_name = (job.metadata_dict or {}).get("vault_account_name") if job else None
    if vault_account_name and _az._cfg("bt_api_host"):
        pv_platform_id = 0 if fa_mode == _FA_MODE_REFERENCE else (
            await ps_api_service.get_platform_id(_az._cfg("clouddb_ps_pravault_platform")))
        pra_url = _az._cfg("bt_api_host")
        if not pra_url.lower().startswith("http"):
            pra_url = f"https://{pra_url}"
        # The GLOBAL mode, deliberately, not fa_mode: this account is the PRA Config API
        # credential for the appliance, shared by every database and tied to no engine.
        # Following the engine's mode would let a SQL Server setting decide how the Vault
        # account for a Postgres database is resolved.
        pv_mode = _az._ps_fa_mode()
        pv_account = pv_secret = ""
        if pv_mode != _FA_MODE_REFERENCE:
            pv_account = _az._cfg("pra_config_api_client_id") or _az._cfg("bt_client_id")
            pv_secret = _az._cfg("pra_config_api_client_secret") or _az._cfg("bt_client_secret")
        pv_fa_id, pv_platform_id, pv_fa_owned = await _resolve_db_functional_account(
            mode=pv_mode,
            config_key="clouddb_ps_pravault_functional_account",
            platform_id=pv_platform_id, platform_tokens=("pra vault",), label="PRA Vault",
            create={"account_name": pv_account, "display_name": f"{name}-pravault-fa",
                    "password": pv_secret,
                    "description": f"PRA Config API functional account for dashboard database {name} (db_id={row.id})"})
        stash["ps_pravault_functional_account_id" if pv_fa_owned
              else "ps_pravault_functional_account_ref"] = pv_fa_id
        reg2 = await ps_resource_service.register_managed_system(
            name=f"{name}-pravault", host_name=pra_url, ip_address="127.0.0.1", port=443,
            functional_account_id=pv_fa_id, platform_id=pv_platform_id,
            workgroup_id=workgroup_id, managed_account_name=vault_account_name, method="pravault")
        stash["ps_pravault_registration_tf_state"] = reg2.get("tf_state_json")
        stash["ps_pravault_system_id"] = reg2.get("managed_system_id")
        stash["ps_pravault_account_id"] = reg2.get("managed_account_id")
        _az.logger.info("clouddb: onboarded PRA Vault managed system db_id=%s system_id=%s (account=%r)",
                    row.id, reg2.get("managed_system_id"), vault_account_name)
    else:
        _az.logger.info("clouddb: no PRA Vault account for db_id=%s — skipping PRA Vault onboarding", row.id)

    _az._stash_on_job(db, job_id, stash)


async def _ps_onboard_post_hoc(db: Session, *, row: CloudDatabase, job_id: str) -> None:
    """Onboard an already-provisioned database into Password Safe: create the dedicated
    managed DB user, re-point the PRA tunnel at it, then register the managed systems.

    The same three steps :func:`run_provision_apply` interleaves with the apply, run
    against a database that already exists — so Password Safe can be turned on for one
    built before the feature was configured, or with the provision checkbox cleared.

    Everything is recorded on the PROVISIONING job's metadata, not on this action's job,
    because that is the single place :func:`run_decommission` looks for it. The
    operator-facing LOG lines go the other way — onto this job, the one they are
    watching. The two used to be the same argument, so a post-hoc registration wrote
    every remedy it had (the rotation grant it applied, or the statement to run by hand
    when it could not) into a provisioning job nobody reopens: on 2026-09-10 a
    PostgreSQL rotation failure was investigated as "the dashboard never issued the
    grant" when the attempt had in fact been logged, out of sight. This job carries the
    progress, the substance and the error.

    **Re-pointing the tunnel is not optional.** Password Safe rotates the managed user,
    and the "PRA Vault Username Password" mirror pushes each rotation into the vaulted
    credential the tunnel injects — so leaving that credential as the master admin means
    the first rotation overwrites an admin password with the managed user's and
    credential injection quietly breaks. The existing jump + Vault account are destroyed
    from their stored Terraform state FIRST: the sra provider offers no import, so
    re-brokering without the destroy would strand the old jump and Vault account in the
    appliance with nothing tracking them."""
    engine = row.engine
    prov_job = _az._provision_job_for(db, row.id)
    if prov_job is None:
        raise _az.CloudDatabaseError(
            "no provisioning job recorded for this database — Password Safe onboarding "
            "needs its Terraform variables (the admin login and catalog) and has "
            "nowhere to record the ids it creates")
    tf_variables = dict((prov_job.metadata_dict or {}).get("tf_variables") or {})

    _az.job_service.update_progress(db, job_id, 25,
                                "Creating the rotatable managed database user…")
    if row.cloud == "azure":
        ctx = await _az._create_db_managed_user_azure(
            db, row=row, log_job_id=job_id, engine=engine, tf_variables=tf_variables)
    elif row.cloud == "gcp":
        ctx = await _az._create_db_managed_user_gcp(
            db, row=row, log_job_id=job_id, engine=engine, tf_variables=tf_variables)
    else:
        ctx = await _az._create_db_managed_user(
            db, row=row, log_job_id=job_id, engine=engine, tf_variables=tf_variables)

    if _az._pra_configured():
        _az.job_service.update_progress(db, job_id, 55,
                                    "Re-pointing the PRA tunnel at the managed user…")
        old_state = (prov_job.metadata_dict or {}).get("tunnel_tf_state")
        if old_state:
            from . import terraform_pra_service as pra
            # Raises on failure, deliberately: stopping here leaves the database exactly
            # as it was, where carrying on would put a second jump for the same database
            # in the appliance and orphan the first.
            await pra.remove_db_tunnel(old_state)
            row.jump_item_id = None
            fresh = dict(prov_job.metadata_dict or {})
            for key in ("tunnel_tf_state", "vault_account_id", "vault_account_name"):
                fresh.pop(key, None)
            prov_job.metadata_dict = fresh
            db.commit()
            _az.logger.info("clouddb: removed the admin-credential tunnel for db_id=%s "
                        "before re-brokering against %s", row.id, ctx["managed_user"])
        await _az._broker_tunnel(db, row=row, job_id=prov_job.id, engine=engine,
                             tf_variables=tf_variables,
                             override_cred=(ctx["managed_user"], ctx["managed_pw"]))
        # _broker_tunnel is non-fatal by design (a provision keeps the database when the
        # tunnel fails). Here it is fatal: the old jump is already gone, so a silent
        # failure would leave the database unreachable with a green job.
        if not row.jump_item_id:
            raise _az.CloudDatabaseError(
                "the PRA tunnel could not be brokered against the managed user, and the "
                "previous jump was removed first — this database currently has no "
                "tunnel. Check the app log for the sra provider error, then run "
                "Register in Password Safe again.")

    _az.job_service.update_progress(db, job_id, 75,
                                "Registering the Password Safe managed systems…")
    # job_id=prov_job.id is the STASH target and must stay there; log_job_id is the
    # only thing that moves.
    await _onboard_ps_managed_systems(db, row=row, job_id=prov_job.id, engine=engine,
                                      tf_variables=tf_variables, ctx=ctx,
                                      log_job_id=job_id)
    if not row.ps_managed_system_id:
        raise _az.CloudDatabaseError("Password Safe returned no managed system id")


async def run_ps_register(db: Session, *, db_id: str, job_id: str,
                          action: str = "register") -> None:
    """Worker entry for a ``clouddb_ps_register`` job: onboard the database into
    Password Safe, or remove that onboarding again. The post-provision counterpart of
    the checkbox on the provision form, and the sibling of
    :func:`run_entitle_register` — like it, failures are FATAL to the job (a post-hoc
    request the operator is watching should not go green on a skipped step)."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        _az.job_service.set_failed(db, job_id, f"database {db_id} not found")
        return
    _az.job_service.set_running(db, job_id)
    try:
        if action == "deregister":
            prov_job = _az._provision_job_for(db, row.id)
            if not _az._has_ps_onboarding((prov_job.metadata_dict or {}) if prov_job else {}):
                raise _az.CloudDatabaseError(
                    "this database has no Password Safe onboarding recorded — nothing "
                    "to remove. An onboarding done outside the dashboard has to be "
                    "removed in Password Safe.")
            errors = await _az._teardown_ps_onboarding(
                db, row=row, prov_job=prov_job, progress_job_id=job_id, progress=40)
            if errors:
                raise _az.CloudDatabaseError("; ".join(errors))
            # The MANAGED user outlives a deregister — unlike a decommission, the
            # database is still here, and that login is what the PRA tunnel injects, so
            # dropping it would break a tunnel the deregister was not asked to touch.
            # The functional account's dedicated login is the opposite case and is
            # dropped: it exists only to serve a Password Safe rotation that no longer
            # exists, and after this its password is held nowhere at all.
            meta = (prov_job.metadata_dict or {}) if prov_job else {}
            leftover = meta.get("ps_db_managed_user")
            also = await _az._drop_dedicated_fa_login(row=row, meta=meta)
            _az.job_service.append_job_log(
                db, job_id,
                f"The managed database user {leftover or _az._managed_user_name(row.id)!r} was "
                f"left in place — it is what the PRA tunnel injects. Drop it by hand if "
                f"you want the database back on its admin login.{also}")
        else:
            reason = _az._ps_ineligible_reason(row)
            if reason:
                raise _az.CloudDatabaseError(reason)
            if not _az._ps_db_onboarding_enabled(row, db):
                raise _az.CloudDatabaseError(
                    "Password Safe database onboarding is not enabled for this cloud — "
                    "see Settings → Integrations → Password Safe "
                    "(clouddb_ps_onboarding_enabled, and for Azure and GCP the "
                    "per-cloud onboarding method must not be 'off')")
            if row.status != "available":
                raise _az.CloudDatabaseError(
                    f"database is {row.status!r} — Password Safe onboarding needs a "
                    + ("running database; start it first"
                       if row.status in ("stopped", "stopping", "starting")
                       else "database that has finished provisioning"))
            if not row.private_host:
                raise _az.CloudDatabaseError("database has no endpoint yet")
            if row.ps_managed_system_id:
                raise _az.CloudDatabaseError(
                    f"already onboarded as Password Safe managed system "
                    f"{row.ps_managed_system_id} — deregister it first to redo it")
            await _ps_onboard_post_hoc(db, row=row, job_id=job_id)
        _az.job_service.set_completed(db, job_id, {
            "db_id": db_id, "action": action,
            "ps_managed_system_id": row.ps_managed_system_id,
            "ps_managed_account_id": row.ps_managed_account_id,
        })
        _az.logger.info("clouddb Password Safe %s complete db_id=%s system_id=%s",
                    action, db_id, row.ps_managed_system_id)
    except Exception as exc:
        _az.job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("clouddb Password Safe %s job failed db_id=%s: %s",
                         action, db_id, exc)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
