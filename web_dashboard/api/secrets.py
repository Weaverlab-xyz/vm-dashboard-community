"""
Secrets backend management API.

GET  /api/secrets/backends     — list supported backend types and descriptions
GET  /api/secrets/config       — active backend + connection config
PATCH /api/secrets/config      — save backend connection config
POST /api/secrets/test         — test the currently configured backend connection
GET  /api/secrets/list         — all known secret keys with backend and value-presence info
POST /api/secrets/migrate      — migrate DB-stored secrets to the configured external backend
GET  /api/secrets/vaults       — registered vaults (multi-vault references) and their scope
PUT  /api/secrets/vaults/{id}  — register or change a vault, optionally scoped to a workstream
DELETE /api/secrets/vaults/{id}
"""
import asyncio
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from ..services import secret_hygiene

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/secrets", tags=["secrets"])

# ── Admin guard ───────────────────────────────────────────────────────────────

def _require_admin(request: Request) -> str:
    """The administrator's username. Raises 401/403 unless the request carries an
    administrator's credential; see ``auth.admin_username_from_request``."""
    from .auth import admin_username_from_request
    return admin_username_from_request(request)


def _require_admin_dep(request: Request) -> None:
    """FastAPI Depends-compatible wrapper around `_require_admin` — secret
    read/update/delete are admin-only. (There is no approval gate; secret
    access is not mediated by an Entitle request.)"""
    _require_admin(request)


# ── Secret registry ───────────────────────────────────────────────────────────
# All secrets the dashboard manages, regardless of which feature they belong to.

# The lists themselves live in services/secret_hygiene.py so the worker-side
# notification scanner can read them without importing a router (a service importing
# from ..api is the dependency direction the wiring tests forbid). Aliased here under
# their original names because this module and api/config_mgmt.py already use them.
_SECRET_REGISTRY = secret_hygiene.SECRET_REGISTRY
_BACKEND_PREFIXES = secret_hygiene.BACKEND_PREFIXES

_VALID_BACKENDS = frozenset(_BACKEND_PREFIXES)
_EXTERNAL_BACKENDS = _VALID_BACKENDS - {"database"}

# Credentials each backend reads to authenticate. Migrating one of these to the
# same backend would brick config resolution on next restart (the dashboard
# can't read its own auth credential through the backend that auth credential
# unlocks), so the migration loop refuses to move them.
_BOOTSTRAP_BLOCKLIST: dict[str, frozenset[str]] = {
    "aws_sm":          frozenset({"aws_secret_access_key"}),
    "azure_kv":        frozenset({"azure_client_secret"}),
    "gcp_sm":          frozenset({"gcp_service_account_json"}),
    "bt_secrets_safe": frozenset({"pscli_client_secret"}),
    # The PAT is how the dashboard reaches WC at all; migrating it into WC
    # would make the backend unreadable without itself. Conditional — see
    # _bootstrap_blocked, which drops it on workload-identity auth.
    "wlc":             frozenset({"wlc_pat"}),
    # The dashboard signs in to Vault with one of these; inside Vault they would be the key
    # to Vault stored in Vault. vault_service refuses such a reference by name as well.
    # Conditional like wlc_pat: on jwt sign-in nothing reads them.
    "vault":           frozenset({"vault_token", "vault_approle_secret_id"}),
}


def _bootstrap_blocked(target_backend: str) -> frozenset[str]:
    """The entries of ``_BOOTSTRAP_BLOCKLIST`` that actually apply right now.

    Static for every backend but two. HashiCorp Vault on ``jwt`` sign-in reads neither
    stored secret, so both migrate. Workload Credentials has two auth modes and
    only the first one stores anything: on ``pat`` the dashboard authenticates with
    a stored token, so that token is a genuine bootstrap credential; on ``entra`` it
    mints a short-lived Entra token from the container's own managed identity and
    ``wlc_pat`` is read by **nothing**. Keeping the block there would leave the one
    secret an operator on workload identity is most entitled to get out of the
    database permanently pinned in it — and would report the reason as "migrating it
    would brick the dashboard", which on that install is simply untrue.

    Asked per migration rather than resolved once at import: the auth mode is
    operator-editable config, and a module-level answer would be whatever was true
    when the worker booted.
    """
    blocked = _BOOTSTRAP_BLOCKLIST.get(target_backend, frozenset())
    if target_backend == "vault":
        from ..services import vault_service
        if vault_service.auth_mode() == vault_service.AUTH_JWT:
            return frozenset()
    if target_backend == "wlc" and "wlc_pat" in blocked:
        from ..services import workload_credentials_service as wlc
        if wlc.auth_mode() == wlc.AUTH_MODE_WORKLOAD:
            return blocked - {"wlc_pat"}
    return blocked


# ── Pydantic models ───────────────────────────────────────────────────────────

class BackendConfigPayload(BaseModel):
    backend: str = "database"
    secrets_aws_region: str = ""
    secrets_aws_prefix: str = "dashboard"
    secrets_azure_kv_url: str = ""
    secrets_gcp_project: str = ""
    secrets_gcp_prefix: str = "dashboard"
    secrets_bt_host: str = ""
    secrets_bt_folder: str = "Dashboard"
    secrets_bt_owner: str = ""
    secrets_wlc_folder: str = "dashboard"
    secrets_vault_path: str = "secret/dashboard"
    secret_max_age_days: int = 0   # flag secrets older than this; 0 = disabled
    windows_admin_secret_backend: str = ""   # "" = automatic; never "database"


class EncryptionPayload(BaseModel):
    aes256: bool


class MigratePayload(BaseModel):
    target_backend: str
    dry_run: bool = False


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/backends")
async def list_backends(request: Request):
    _require_admin(request)
    from ..services import config_service as cs
    backends = [
        {
            "id":          "database",
            "label":       "Database (encrypted)",
            "description": "Secrets are encrypted and stored in the local PostgreSQL/SQLite database.",
        },
        {
            "id":          "aws_sm",
            "label":       "AWS Secrets Manager",
            "description": "Secrets are stored in AWS Secrets Manager using your configured AWS credentials.",
        },
        {
            "id":          "azure_kv",
            "label":       "Azure Key Vault",
            "description": "Secrets are stored in Azure Key Vault using your configured service principal.",
        },
        {
            "id":          "gcp_sm",
            "label":       "GCP Secret Manager",
            "description": "Secrets are stored in Google Cloud Secret Manager using your configured service account.",
        },
        {
            "id":          "bt_secrets_safe",
            "label":       "BeyondTrust Secrets Safe",
            "description": "Secrets are stored in BeyondTrust Password Safe using your configured ps-cli credentials.",
        },
    ]
    # Listed only while the Workload Credentials integration is on (Settings ->
    # Integrations -> BeyondTrust).
    if cs.get_bool("workload_credentials_enabled", False):
        backends.append({
            "id":          "wlc",
            "label":       "BeyondTrust Workload Credentials",
            "description": "Static KV secrets are stored in BeyondTrust Workload Credentials "
                           "using your configured site and personal access token.",
        })
    # Listed only while the HashiCorp Vault preview is on (Settings -> Preview features).
    if cs.get_bool("vault_enabled", False):
        backends.append({
            "id":          "vault",
            "label":       "HashiCorp Vault (preview)",
            "description": "Secrets are written to a HashiCorp Vault KV mount, one secret "
                           "per key under the path below, using the sign-in configured "
                           "under Settings -> Preview features -> HashiCorp Vault.",
        })
    return backends


@router.get("/credential-sources")
async def get_credential_sources(request: Request):
    """Which credential posture each cloud is actually running on, and lease health.

    Exists because "did the flip take effect?" is otherwise unanswerable from the UI. A
    cloud whose lease is broken and a cloud legitimately still on the static tier behave
    identically from the outside — the same shape as the dead-endpoint tile that hid for
    an entire install's lifetime because "unavailable" was the catch-all for both.

    Reports **every** purpose the cloud holds a lease for, not just ``provision``. That
    single-purpose read was itself an instance of the bug above: once a read-only dynamic
    secret is configured, ``provision`` is no longer the lease serving traffic — it is
    minted per job and left to expire — so reporting it alone rendered a reassuring "no
    usable lease yet" while the everyday lease was failing every sweep with a 401. The
    panel whose whole job is answering "is this working?" could not see the only row that
    knew.

    ``on_demand`` is what keeps the extra row from becoming a new false alarm: a purpose
    nothing pre-mints legitimately has no lease between jobs.

    Never returns a credential, only its provenance and expiry. GCP is included and always
    reports `static` or `unconfigured`: Workload Credentials does not mint GCP
    credentials, and showing the cloud rather than omitting it is what makes that a
    documented boundary instead of a gap the operator has to infer.
    """
    _require_admin(request)
    from ..services import cloud_federation
    from ..services import workload_credential_lease as leases
    out = []
    for cloud in ("aws", "azure", "gcp"):
        source = leases.source_for(cloud)
        entry = {"cloud": cloud, "source": source, "leases": [], "problem": "",
                 "issuer": leases.issuer_for(cloud),
                 "federation_shadowed": cloud_federation.shadowed(cloud)}
        if source == "dynamic":
            configured = leases.purposes_for(cloud)
            if not configured:
                # On the dynamic tier with nothing to mint from. `credentials()` raises on
                # this, so every call to the cloud is already failing — name the missing
                # key rather than showing a blank row and letting it read as healthy.
                entry["problem"] = (
                    f"on the dynamic tier but no Vault role is named (vault_{cloud}_role)"
                    if entry["issuer"] == leases.ISSUER_VAULT else
                    "on the dynamic tier but no dynamic secret is named "
                    f"(wlc_{cloud}_secret_name)")
            on_demand = set(configured) - set(leases.warm_purposes_for(cloud))
            serving = leases.default_purpose(cloud)
            for purpose in configured:
                lease = leases.status(cloud, purpose)
                lease["on_demand"] = purpose in on_demand
                lease["serving_requests"] = purpose == serving
                entry["leases"].append(lease)
            if leases.everyday_from_federation(cloud):
                # No everyday lease to report: say what serves requests instead, and
                # why it cannot, since outside jobs that is every call to the cloud.
                entry["everyday"] = {"source": cloud_federation.SOURCE,
                                     "problem": cloud_federation.reason(cloud)}
        out.append(entry)
    return {"clouds": out}


@router.post("/wlc/test")
async def test_workload_credentials(request: Request):
    """Authenticate against Workload Credentials without issuing a credential.

    ``GET /session`` validates the PAT, the site id and the API version in one call and
    is **unmetered**, so this is free to press repeatedly — unlike a dynamic issuance,
    which is billed.

    Exists because nothing else on the panel answers "is my token good?".
    ``/credential-sources`` replays the *last recorded* lease error out of the database,
    so a revoked PAT, a mistyped folder and a stale row all render the same, and the
    error text can outlive the problem entirely. Until now the only way to separate them
    was the curl in the integration guide's Troubleshooting section.

    Tests what is **saved**, not what is typed in the form — the same contract as the
    OIDC discovery probe, and the only one that matches what a real mint would use.
    """
    _require_admin(request)
    from ..services import workload_credentials_service as wlc
    if not wlc.configured():
        # Named per auth mode: on a workload identity there is no token to set, and
        # asking for one sends the operator after a credential they chose not to hold.
        raise HTTPException(
            status_code=400,
            detail="Set " + ", ".join(wlc.missing_settings()) + ", save, then test.")
    try:
        return await asyncio.to_thread(wlc.test_connection)
    except wlc.WorkloadCredentialsError as exc:
        # 502: the dashboard is fine, the upstream answer was not. The message carries
        # BeyondTrust's own coded wording, which is the part that distinguishes a
        # revoked token from a wrong site — so it must reach the operator intact.
        raise HTTPException(status_code=502, detail=str(exc))


@router.post("/vault/test")
async def test_vault(request: Request):
    """Sign in to HashiCorp Vault and look the token up, without reading a secret.

    Tests what is **saved**, like the Workload Credentials probe above. 400 when a setting
    is missing or the preview is off; 502 when Vault answered with a refusal, whose text
    (Vault's own) is what tells a wrong secret ID from a missing policy.
    """
    _require_admin(request)
    from ..services import vault_service
    if not vault_service.enabled():
        raise HTTPException(status_code=400, detail="HashiCorp Vault is a preview feature "
                            "and is turned off. Turn it on under Settings → Preview.")
    if not vault_service.configured():
        raise HTTPException(
            status_code=400,
            detail="Set " + ", ".join(vault_service.missing_settings()) + ", save, then test.")
    try:
        return await asyncio.to_thread(vault_service.test_connection)
    except vault_service.VaultError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@router.get("/config")
async def get_backend_config(request: Request):
    _require_admin(request)
    from ..services import config_service as cs
    return {
        "backend":             cs.get("secrets_backend", "database"),
        "secrets_aws_region":  cs.get("secrets_aws_region", ""),
        "secrets_aws_prefix":  cs.get("secrets_aws_prefix", "dashboard"),
        "secrets_azure_kv_url": cs.get("secrets_azure_kv_url", ""),
        "secrets_gcp_project": cs.get("secrets_gcp_project", ""),
        "secrets_gcp_prefix":  cs.get("secrets_gcp_prefix", "dashboard"),
        "secrets_bt_host":     cs.get("secrets_bt_host", ""),
        "secrets_bt_folder":   cs.get("secrets_bt_folder", "Dashboard"),
        "secrets_bt_owner":    cs.get("secrets_bt_owner", ""),
        "secrets_wlc_folder":  cs.get("secrets_wlc_folder", "dashboard"),
        "secrets_vault_path":  cs.get("secrets_vault_path", "secret/dashboard"),
        "secret_max_age_days": int(cs.get("secret_max_age_days") or 0),
        "windows_admin_secret_backend": cs.get("windows_admin_secret_backend", ""),
    }


@router.patch("/config")
async def update_backend_config(payload: BackendConfigPayload, request: Request):
    _require_admin(request)
    if payload.backend not in _VALID_BACKENDS:
        raise HTTPException(status_code=400, detail=f"Unknown backend: {payload.backend!r}")
    from ..services import windows_admin_secret
    win = (payload.windows_admin_secret_backend or "").strip().lower()
    if win and (win == windows_admin_secret.FORBIDDEN_BACKEND
                or win not in _VALID_BACKENDS):
        raise HTTPException(
            status_code=400,
            detail=f"windows_admin_secret_backend {win!r} is not allowed — Windows "
                   "administrator passwords go to an external secret manager, never the "
                   "dashboard database. Leave it blank for automatic.")
    from ..services import vault_service
    try:
        vault_path = vault_service.valid_base_path(payload.secrets_vault_path)
    except vault_service.VaultError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    from ..services import config_service as cs
    cs.set_many({
        "secrets_backend":      payload.backend,
        "secrets_aws_region":   payload.secrets_aws_region,
        "secrets_aws_prefix":   payload.secrets_aws_prefix,
        "secrets_azure_kv_url": payload.secrets_azure_kv_url,
        "secrets_gcp_project":  payload.secrets_gcp_project,
        "secrets_gcp_prefix":   payload.secrets_gcp_prefix,
        "secrets_bt_host":      payload.secrets_bt_host,
        "secrets_bt_folder":    payload.secrets_bt_folder,
        "secrets_bt_owner":     payload.secrets_bt_owner,
        "secrets_wlc_folder":   payload.secrets_wlc_folder,
        "secrets_vault_path":   vault_path,
        "secret_max_age_days":  str(max(0, payload.secret_max_age_days)),
        "windows_admin_secret_backend": win,
    })
    logger.info("Secrets backend config updated: backend=%s", payload.backend)
    return {"ok": True}


@router.get("/encryption")
def get_encryption(request: Request):
    """How the secrets in the dashboard's own database are encrypted. Counts, no values."""
    _require_admin(request)
    from ..database import SessionLocal
    from ..services import config_service as cs
    with SessionLocal() as db:
        return cs.encryption_status(db)


@router.post("/encryption")
def set_encryption(payload: EncryptionPayload, request: Request):
    """Re-encrypt every stored secret as AES-256-GCM, or back to Fernet before going back to
    a release that reads only that. Safe to repeat."""
    username = _require_admin(request)
    from ..database import SessionLocal
    from ..services import config_service as cs
    from ..services import job_service
    with SessionLocal() as db:
        moved = cs.set_aes256(db, payload.aes256)
        job_service.log_audit(db, username, "stored_secret_encryption_changed",
                              details={"aes256": payload.aes256, "moved": moved})
        return {"moved": moved, **cs.encryption_status(db)}


@router.post("/test")
async def test_backend(request: Request):
    _require_admin(request)
    from ..services import config_service as cs
    from ..services import secrets_backend_service as sbs
    backend = cs.get("secrets_backend", "database")
    if backend == "database":
        return {"ok": True, "message": "Database backend is always available."}
    try:
        result = await asyncio.to_thread(sbs.test_sync, backend)
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@router.get("/list")
async def list_secrets(request: Request):
    _require_admin(request)
    from ..services import config_service as cs

    result = []
    for key, description in _SECRET_REGISTRY:
        # Read the raw stored value (without external resolution) to show where
        # it lives. get_raw() reads the correctly-keyed global row; reaching into
        # _cache directly here would miss it — the cache is keyed on (key, None)
        # tuples, not bare key strings.
        raw = cs.get_raw(key)

        has_value = bool(raw)
        backend = "database"
        ref = ""
        for b_id, prefix in _BACKEND_PREFIXES.items():
            if prefix and raw.startswith(prefix):
                backend = b_id
                ref = raw[len(prefix):]
                break

        result.append({
            "key":         key,
            "description": description,
            "has_value":   has_value,
            "backend":     backend,
            "ref":         ref,
        })
    return result


@router.get("/staleness")
async def secret_staleness(request: Request):
    """Per-secret age + staleness for the config-secret registry.

    For external-vault references the age comes from the backend's own
    last-changed date (so a secret rotated in the vault reads as fresh); DB-stored
    secrets — and refs the vault can't date — use the dashboard's
    ``AppConfig.updated_at``. A secret is flagged ``stale`` when its age reaches
    ``secret_max_age_days`` (0 = disabled). Admin-only, read-only.
    """
    _require_admin(request)
    from ..services import cloud_executor

    def _collect() -> dict:
        # Session opened and closed on the worker thread, so its whole lifecycle stays on
        # one thread rather than being handed across.
        from ..database import SessionLocal
        db = SessionLocal()
        try:
            return secret_hygiene.collect(db)
        finally:
            db.close()

    # Off the event loop, and under a deadline. `secret_hygiene.collect` is a plain
    # blocking function that fans out one describe_reference per registered secret, each a
    # Key Vault / Secrets Manager / GCP SM / Password Safe round-trip. Called directly from
    # this `async def` it stalled the ENTIRE gunicorn worker's event loop — every other
    # request on that worker, cloud or not — for as long as those vault calls took. It is
    # memoised for 300s in config_service, so it was not every request; but the dashboard's
    # attention panel polls this every 20s, so an admin with the page open hit it several
    # times an hour. No thread pool was involved: there was no pool at all.
    try:
        return await cloud_executor.run("secrets", _collect)
    except cloud_executor.CloudCallError as exc:
        # Saturated or over deadline. 503 matches what a vault failure already returns, so
        # the page's existing handling is unchanged.
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/migrate")
async def migrate_secrets(payload: MigratePayload, request: Request):
    """
    Read every DB-stored secret, write it to the target external backend,
    then replace the DB value with the backend reference string.

    Secrets already on a different external backend are skipped.
    On dry_run=True, no writes are performed and no DB values are changed.
    The secrets_backend config key is updated to target_backend only when
    all migrations succeed and dry_run is False.
    """
    _require_admin(request)

    if payload.target_backend not in _EXTERNAL_BACKENDS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid target backend {payload.target_backend!r}. "
                   f"Choose one of: {', '.join(sorted(_EXTERNAL_BACKENDS))}",
        )

    from ..services import config_service as cs
    from ..services import secrets_backend_service as sbs

    if payload.target_backend == "wlc" and not cs.get_bool(
            "workload_credentials_enabled", False):
        # The backend id is valid but the feature is off, so every write below would
        # fail with "Workload Credentials is not configured" — once per secret, which
        # reads as a broken vault rather than an unset flag. /backends omits wlc while
        # the flag is off, so the UI cannot offer it; a direct API call still can.
        raise HTTPException(
            status_code=400,
            detail="Workload Credentials is currently off. Enable it under "
                   "Settings -> Integrations -> BeyondTrust (and configure the "
                   "site) before migrating secrets into it.",
        )

    if payload.target_backend == "vault" and not cs.get_bool("vault_enabled", False):
        raise HTTPException(
            status_code=400,
            detail="HashiCorp Vault is a preview feature and is turned off. Turn it on under "
                   "Settings -> Preview features and configure it before migrating secrets "
                   "into it.",
        )

    target_prefix = _BACKEND_PREFIXES[payload.target_backend]
    blocked = _bootstrap_blocked(payload.target_backend)

    migrated: list[dict] = []
    skipped:  list[dict] = []
    errors:   list[dict] = []

    for key, description in _SECRET_REGISTRY:
        if key in blocked:
            reason = (f"bootstrap credential — {payload.target_backend} reads this "
                      f"to authenticate; migrating it would brick the dashboard")
            if payload.target_backend == "wlc":
                # There is a way out of this one, and it is the whole point of the
                # second auth mode — say so here rather than leaving the operator
                # with a permanent-looking refusal.
                reason += (". Switch Workload Credentials to workload-identity "
                           "(entra) auth and re-run: on that mode nothing reads "
                           "the PAT, so it migrates like any other secret")
            skipped.append({"key": key, "reason": reason, "bootstrap": True})
            continue

        # Raw stored value (external refs left unresolved so we can detect
        # their backend prefix below). Read via get_raw() — the cache is keyed
        # on (key, None) tuples, so a bare-key _cache.get(key) never matches.
        raw = cs.get_raw(key)

        if not raw:
            skipped.append({"key": key, "reason": "not configured"})
            continue

        # Check if it is already an external reference
        current_backend = "database"
        current_ref = ""
        for b_id, pfx in _BACKEND_PREFIXES.items():
            if pfx and raw.startswith(pfx):
                current_backend = b_id
                current_ref = raw[len(pfx):]
                break

        if current_backend == payload.target_backend:
            skipped.append({"key": key, "reason": "already on target backend", "ref": current_ref})
            continue

        if current_backend != "database":
            skipped.append({
                "key": key,
                "reason": f"stored in {current_backend} — migrate manually or restore to database first",
            })
            continue

        # raw is an encrypted DB value — resolve the plaintext
        plaintext = cs.get(key)
        if not plaintext:
            skipped.append({"key": key, "reason": "decryption returned empty value"})
            continue

        if payload.dry_run:
            migrated.append({"key": key, "description": description, "dry_run": True})
            continue

        try:
            ref = await asyncio.to_thread(sbs.write_sync, payload.target_backend, key, plaintext)
            new_db_value = f"{target_prefix}{ref}"
            cs.set(key, new_db_value)
            migrated.append({"key": key, "description": description, "ref": ref})
            logger.info("Migrated secret %s to %s (ref=%s)", key, payload.target_backend, ref)
        except Exception as exc:
            errors.append({"key": key, "error": str(exc)})
            logger.error("Failed to migrate secret %s: %s", key, exc)

    if not payload.dry_run and migrated and not errors:
        cs.set("secrets_backend", payload.target_backend)

    return {
        "target_backend": payload.target_backend,
        "dry_run":        payload.dry_run,
        "migrated":       migrated,
        "skipped":        skipped,
        "errors":         errors,
    }


# ── Per-secret CRUD ───────────────────────────────────────────────────────────
#
# All secret values are constrained to JSON (validate_json_value in
# secrets_backend_service) so the UI can ship one editor that works across
# every backend. The endpoints below mirror the existing /list/test/migrate
# admin guard.
#
# BSS (BeyondTrust Secrets Safe) gets two additional read-only endpoints to
# enumerate Safes and Folders so the frontend can render a tree. Write/delete
# on safes and folders is intentionally NOT exposed — ps-cli doesn't provide
# those operations; operators manage Safe/Folder lifecycle in BeyondInsight.

class SecretCreateRequest(BaseModel):
    backend: str
    key:     str
    value:   str  # must be valid JSON


class SecretUpdateRequest(BaseModel):
    backend: str
    value:   str  # must be valid JSON


@router.get("/items")
async def list_secret_items(request: Request, backend: str, folder: str = ""):
    """List secrets in the named backend. For bt_secrets_safe, pass ?folder=
    to scope the result to a single Folder; omitted means the configured
    default folder."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        items = await asyncio.to_thread(sbs.list_sync, backend, folder=folder)
    except (ValueError, Exception) as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"backend": backend, "items": items, "count": len(items)}


# Secret read/update/delete are admin-only (`_require_admin_dep`). Create is
# likewise admin-gated below via `_require_admin`. There is no approval gate.
@router.get("/items/{backend}/{ref:path}", dependencies=[Depends(_require_admin_dep)])
async def get_secret_item(backend: str, ref: str):
    """Return the value of one secret. Value is whatever string is stored —
    the editor on the frontend treats it as JSON."""
    from ..services import secrets_backend_service as sbs
    try:
        value = await asyncio.to_thread(sbs.read_sync, backend, ref)
    except (ValueError, Exception) as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"backend": backend, "ref": ref, "value": value}


@router.post("/items", status_code=201)
async def create_secret_item(payload: SecretCreateRequest, request: Request):
    """Create a new secret. Value must parse as JSON. Admin-only."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        ref = await asyncio.to_thread(
            sbs.write_sync_validated, payload.backend, payload.key, payload.value,
        )
    except (ValueError, Exception) as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"backend": payload.backend, "key": payload.key, "ref": ref}


@router.patch("/items/{backend}/{ref:path}", dependencies=[Depends(_require_admin_dep)])
async def update_secret_item(backend: str, ref: str, payload: SecretUpdateRequest):
    """Update the value of an existing secret. New value must parse as JSON.
    The path's `backend` and the body's `backend` must agree.

    Goes through `update_sync_validated`, which addresses the secret by the
    reference the browse list handed out. The create path's writer would re-derive
    a name from it and write somewhere else — editing
    `dashboard/aws_secret_access_key` lands at
    `dashboard/dashboard/aws_secret_access_key` — leaving the original serving its
    old value while the save returns 200.
    """
    if payload.backend != backend:
        raise HTTPException(status_code=400, detail="backend in URL and body must match")
    from ..services import secrets_backend_service as sbs
    try:
        new_ref = await asyncio.to_thread(
            sbs.update_sync_validated, backend, ref, payload.value,
        )
    except (ValueError, Exception) as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"backend": backend, "ref": new_ref}


@router.delete("/items/{backend}/{ref:path}", dependencies=[Depends(_require_admin_dep)])
async def delete_secret_item(backend: str, ref: str):
    """Delete a secret."""
    from ..services import secrets_backend_service as sbs
    try:
        await asyncio.to_thread(sbs.delete_sync, backend, ref)
    except (ValueError, Exception) as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "backend": backend, "ref": ref}


# ── BSS hierarchy CRUD ───────────────────────────────────────────────────────
#
# ps-cli exposes create-safe / update-safe / delete-safe and create / delete
# for folders, so the dashboard ships the full hierarchy CRUD. Operations
# below thin-wrap the secrets_backend_service helpers.

class BssSafeCreate(BaseModel):
    name: str
    description: str = ""


class BssSafeUpdate(BaseModel):
    name: str  # new name


class BssFolderCreate(BaseModel):
    parent_id: str  # Safe GUID for top-level folders; Folder GUID for nested
    name: str


@router.get("/bss/safes")
async def list_bss_safes(request: Request):
    """List BeyondTrust Safes (top-level containers)."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        safes = await asyncio.to_thread(sbs.list_bt_safes)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"safes": safes, "count": len(safes)}


@router.post("/bss/safes", status_code=201)
async def create_bss_safe(payload: BssSafeCreate, request: Request):
    """Create a new BeyondTrust Safe via `ps-cli create-safe`."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        safe = await asyncio.to_thread(sbs.create_bt_safe, payload.name, payload.description)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return safe


@router.patch("/bss/safes/{safe_id}")
async def update_bss_safe(safe_id: str, payload: BssSafeUpdate, request: Request):
    """Rename a BeyondTrust Safe via `ps-cli update-safe`."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        safe = await asyncio.to_thread(sbs.update_bt_safe, safe_id, payload.name)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return safe


@router.delete("/bss/safes/{safe_id}")
async def delete_bss_safe(safe_id: str, request: Request):
    """Delete a BeyondTrust Safe via `ps-cli delete-safe`."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        await asyncio.to_thread(sbs.delete_bt_safe, safe_id)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "id": safe_id}


@router.get("/bss/folders")
async def list_bss_folders(request: Request, safe: str = ""):
    """List BeyondTrust Folders. Pass ?safe= to scope to one Safe."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        folders = await asyncio.to_thread(sbs.list_bt_folders, safe)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"folders": folders, "count": len(folders), "safe": safe}


@router.post("/bss/folders", status_code=201)
async def create_bss_folder(payload: BssFolderCreate, request: Request):
    """Create a new BeyondTrust Folder via `ps-cli create`."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        folder = await asyncio.to_thread(sbs.create_bt_folder, payload.parent_id, payload.name)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return folder


@router.delete("/bss/folders/{folder_id}")
async def delete_bss_folder(folder_id: str, request: Request):
    """Delete a BeyondTrust Folder via `ps-cli delete`. ps-cli refuses to
    delete a folder that still contains child folders or secrets — the
    error is surfaced to the caller as-is."""
    _require_admin(request)
    from ..services import secrets_backend_service as sbs
    try:
        await asyncio.to_thread(sbs.delete_bt_folder, folder_id)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "id": folder_id}


# ── Vault registry ────────────────────────────────────────────────────────────
# A reference can name a registered vault (`azure_kv://<vault-id>/<secret>`), and a vault
# can be scoped to one workstream: it then resolves only for that workstream's deploys
# (services/secret_vault_service). Administrator-only, like everything on this page, and
# audited, because a scope decides which team's deploys can read a vault at all.

class VaultRequest(BaseModel):
    backend: str
    endpoint: str
    workgroup: str | None = None


def _vault_db():
    from ..database import SessionLocal
    return SessionLocal()


def _audit_vault(request: Request, action: str, **details) -> None:
    from .auth import admin_username_from_request
    from ..services import job_service
    db = _vault_db()
    try:
        job_service.log_audit(db, admin_username_from_request(request), action,
                              details=details)
    finally:
        db.close()


@router.get("/vaults")
async def list_vaults(request: Request):
    _require_admin(request)
    from ..services import secret_vault_service as svs
    db = _vault_db()
    try:
        return {"vaults": svs.list_vaults(db)}
    finally:
        db.close()


@router.put("/vaults/{vault_id}")
async def put_vault(vault_id: str, payload: VaultRequest, request: Request):
    _require_admin(request)
    from ..services import secret_vault_service as svs
    db = _vault_db()
    try:
        row = svs.upsert(db, vault_id, payload.backend, payload.endpoint, payload.workgroup)
    except svs.VaultError as e:
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        db.close()
    _audit_vault(request, "secret_vault_update", **row)
    return row


@router.delete("/vaults/{vault_id}")
async def delete_vault(vault_id: str, request: Request):
    _require_admin(request)
    from ..services import secret_vault_service as svs
    db = _vault_db()
    try:
        svs.delete(db, vault_id)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except svs.VaultError as e:
        raise HTTPException(status_code=409, detail=str(e))
    finally:
        db.close()
    _audit_vault(request, "secret_vault_delete", id=vault_id)
    return {"ok": True}
