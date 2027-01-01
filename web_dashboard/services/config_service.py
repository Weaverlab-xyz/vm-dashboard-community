"""
Encrypted key-value configuration store backed by the `app_config` DB table.

Values are encrypted with a key derived from JWT_SECRET_KEY (or CONFIG_ENCRYPTION_KEY) so
secrets at rest are protected even if someone gets direct DB access: AES-256-GCM on a new
install, Fernet (AES-128) on an older one until it is switched. See "Encryption" below.

An in-memory cache (populated on first access, updated on write) keeps
service calls fast after the initial DB round-trip.

External backend references: after a secrets migration the DB value for a
secret key may be a reference string with a backend prefix. Two shapes are
recognised:

Legacy (single-vault, the historical default):
  aws_sm://dashboard/epml_pat
  azure_kv://epml-pat
  gcp_sm://dashboard-epml-pat
  bt_safe://Dashboard/epml_pat

Multi-vault (used when an operator has registered named vaults in the
`secret_vaults` table):
  azure_kv://primary/epml-pat
  azure_kv://tenant-alpha-eu/epml-pat
  aws_sm://dev-account/dashboard/epml_pat

The multi-vault parser only treats the first slash-segment as a vault id
if it matches a registered ``SecretVault.id`` for that backend. Otherwise
the whole reference is passed through to the read function as-is — so
legacy refs like ``aws_sm://dashboard/epml_pat`` keep working even when
the secret_vaults table is non-empty.

get() detects these prefixes and resolves them transparently. Resolved
values are cached in _ext_cache for EXT_CACHE_TTL seconds so every service
call doesn't hit the external API.

Workgroup scoping: get() accepts an optional ``workgroup`` arg. When given,
lookup prefers a (key, workgroup) row, then falls back to (key, NULL).
Community installs leave the column NULL on every row and pass workgroup=None;
the column exists for schema parity with the prod multi-tenant deployment.
"""
import base64
import hashlib
import logging
import os
import struct
import threading
import time
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

logger = logging.getLogger(__name__)

_cache: dict = {}
_cache_lock = threading.Lock()
_cache_loaded: bool = False
_cache_loaded_at: float = 0.0
_setup_complete: Optional[bool] = None

# Time-to-live for the in-memory config cache. Bounds how long another gunicorn
# worker can keep serving stale values after this process writes new ones
# (config_service.set_many only invalidates the local worker's cache).
_CACHE_TTL_SECONDS = 5.0

# External-backend value cache: key → (resolved_value, expiry_ts)
_ext_cache: dict[str, tuple[str, float]] = {}
_ext_cache_lock = threading.Lock()
EXT_CACHE_TTL = 300  # seconds

# Prefix → backend identifier (must match secrets_backend_service dispatch keys)
_EXT_PREFIXES: dict[str, str] = {
    "aws_sm://":   "aws_sm",
    "azure_kv://": "azure_kv",
    "gcp_sm://":   "gcp_sm",
    "bt_safe://":  "bt_secrets_safe",
    "wlc://":      "wlc",
    "vault://":    "vault",
}


# ── Encryption ────────────────────────────────────────────────────────────────
#
# Two token formats, both always readable:
#
#   v1  Fernet: AES-128-CBC with HMAC-SHA256.
#   v2  AES-256-GCM: base64url(80 00 00 00 02 | minted u32 | nonce[12] | ciphertext+tag),
#       with the first nine bytes authenticated and the plaintext padded to 32.
#
# A v2 token looks like a Fernet token on purpose. A release that knows only v1 returns a
# value it does not recognise AS the secret, so any other prefix would make a not yet
# updated worker, or a rollback, use ciphertext as a password. This shape it takes for a
# Fernet token under a lost key, and reads as empty. The 02 is a timestamp bit Fernet does
# not reach until 2242, so the two cannot be confused.
#
# Empty is still harmful there: a release before agent signing keys could be rotated mints a
# new one over a key it reads as empty, and every agent then rejects the dashboard. So which format is
# WRITTEN is a stored setting, on from the first boot of a new install and otherwise
# switched by an administrator once every container runs a release that reads v2.

_V2_HEADER = b"\x80\x00\x00\x00\x02"
_V2_NONCE_BYTES = 12
_V2_PAD = 32
_V2_INFO = b"vm-dashboard stored secret v2"
_CLOCK_SKEW_S = 60          # what Fernet allows for its own ttl check

#: The app_config row that says new values are written as v2.
AES256_KEY = "stored_secrets_aes256_enabled"


def _derive(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def _fernet() -> MultiFernet:
    """Encrypt with the primary key; decrypt with any key still in service.

    Primary is ``config_encryption_key`` when set, else the key derived from
    ``jwt_secret_key`` -- the only key there was before, which is why it stays in the list:
    rows written under it read until ``reencrypt_stored_secrets`` has moved them.
    """
    from ..config import settings
    legacy = _derive(settings.jwt_secret_key)
    if settings.config_encryption_key:
        return MultiFernet([_derive(settings.config_encryption_key), legacy])
    return MultiFernet([legacy])


def _aes_keys() -> list:
    """The v2 keys, primary first: the same two secrets as :func:`_fernet`, through HKDF."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from ..config import settings
    return [AESGCM(HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                        info=_V2_INFO).derive(secret.encode()))
            for secret in (settings.config_encryption_key, settings.jwt_secret_key) if secret]


def _raw_token(token: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(token.encode())
    except ValueError:      # binascii.Error, and a non-ASCII string
        return b""


def _is_v2(token: str) -> bool:
    # Eight characters are the first six bytes: enough to tell, without decoding the rest.
    return _raw_token(token[:8]).startswith(_V2_HEADER)


def _seal_v2(value: str) -> str:
    from cryptography.hazmat.primitives import padding
    padder = padding.PKCS7(_V2_PAD * 8).padder()
    padded = padder.update(value.encode()) + padder.finalize()
    head = _V2_HEADER + struct.pack(">I", int(time.time()))
    nonce = os.urandom(_V2_NONCE_BYTES)
    return base64.urlsafe_b64encode(
        head + nonce + _aes_keys()[0].encrypt(nonce, padded, head)).decode()


def _open_v2(token: str, ttl: Optional[int] = None, *, primary_only: bool = False) -> str:
    """The plaintext of a v2 token; ``InvalidToken`` for everything else, as Fernet does."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import padding
    raw = _raw_token(token)
    body = len(_V2_HEADER) + 4
    if not raw.startswith(_V2_HEADER) or len(raw) < body + _V2_NONCE_BYTES + _V2_PAD + 16:
        raise InvalidToken
    head, nonce = raw[:body], raw[body:body + _V2_NONCE_BYTES]
    for key in _aes_keys()[:1 if primary_only else None]:
        try:
            padded = key.decrypt(nonce, raw[body + _V2_NONCE_BYTES:], head)
        except InvalidTag:
            continue
        if ttl is not None:
            minted, now = struct.unpack(">I", head[-4:])[0], int(time.time())
            if minted + ttl < now or minted > now + _CLOCK_SKEW_S:
                raise InvalidToken
        unpadder = padding.PKCS7(_V2_PAD * 8).unpadder()
        return (unpadder.update(padded) + unpadder.finalize()).decode()
    raise InvalidToken


def _open(token: str, ttl: Optional[int] = None) -> str:
    """The plaintext of a token in either format, or ``InvalidToken``."""
    if _is_v2(token):
        return _open_v2(token, ttl)
    return _fernet().decrypt(token.encode(), ttl=ttl).decode()


def aes256_enabled() -> bool:
    """Whether new values are written as v2. Read from the cache rather than through
    ``get``: this answers for every write, and a database that cannot be read must not stop
    a value being encrypted. v1 is what every release reads, so it is the answer then."""
    from sqlalchemy.exc import SQLAlchemyError
    try:
        _ensure_loaded()
    except SQLAlchemyError:
        return False
    with _cache_lock:
        return _cache.get((AES256_KEY, None)) == "1"


def _encrypt(value: str) -> str:
    if aes256_enabled():
        return _seal_v2(value)
    return _fernet().encrypt(value.encode()).decode()


def _looks_encrypted(token: str) -> bool:
    """True if ``token`` is shaped like a token of either format: 0x80, a timestamp, then at
    least 48 bytes, urlsafe-base64 encoded."""
    if not token.startswith("gAAAAA") or len(token) < 76:
        return False
    try:
        raw = base64.urlsafe_b64decode(token.encode())
    except Exception:
        return False
    return len(raw) >= 57 and raw[0] == 0x80


_undecryptable_logged = False


def _decrypt(token: str) -> str:
    """The plaintext of ``token``, or ``token`` itself when it was never encrypted.

    A plain-text legacy row (from before encryption) reads as itself. A value that IS a
    token and will not decrypt -- the key changed -- reads as "" and is logged:
    returning the ciphertext, as this once did, handed it to callers as if it were the
    password, and they used it, displayed it, or wrote it back encrypted a second time.
    """
    global _undecryptable_logged
    try:
        return _open(token)
    except InvalidToken:
        if not _looks_encrypted(token):
            return token
        if not _undecryptable_logged:
            _undecryptable_logged = True
            logger.error(
                "A stored secret is encrypted with a key this process does not have; it "
                "reads as empty. JWT_SECRET_KEY (or CONFIG_ENCRYPTION_KEY) differs from the "
                "one that wrote it. Restore the original key, or re-enter the secret.")
        return ""
    except Exception:
        return token


# Tables whose secrets live as long as the thing they configure, and so are moved to the
# current key and format. The short-lived ones (upload-session handles, credential leases,
# relay output) are left to expire as they are.
_REENCRYPT_COLUMNS = (
    ("AppConfig", "value"),
    ("HypervisorConnection", "secret_enc"),
    ("BeyondTrustTenant", "secret_enc"),
    ("BeyondTrustTenant", "install_key_enc"),
    ("NotificationEndpoint", "url"),
    ("NotificationEndpoint", "secret"),
    ("NotificationEndpoint", "auth_client_secret"),
    ("RunnerCredentialGrant", "values_enc"),
)


def _is_current(token: str, aes256: bool) -> bool:
    """Whether ``token`` is already in the format being written, under the primary key."""
    from ..config import settings
    if _is_v2(token) != aes256:
        return False
    try:
        if aes256:
            _open_v2(token, primary_only=True)
        else:
            _derive(settings.config_encryption_key or settings.jwt_secret_key).decrypt(
                token.encode())
        return True
    except InvalidToken:
        return False


def _stored_tokens(db):
    """``(model, column, value)`` for every long-lived value that is encrypted."""
    from .. import database
    for model_name, column in _REENCRYPT_COLUMNS:
        model = getattr(database, model_name)
        for (value,) in db.query(getattr(model, column)).all():
            if value and _looks_encrypted(value):
                yield model, column, value


def reencrypt_stored_secrets(db) -> int:
    """Bring every long-lived stored secret to the current key and format.

    Covers a newly set ``config_encryption_key`` and a change of format in either
    direction. A value no key can read is left as it is (``_decrypt`` reports it). Returns
    the number of values moved; 0 when there is nothing to do.

    Each value is replaced only where it is still the one that was read. This also runs
    while the dashboard is in use, and must not put back a password somebody just changed.
    """
    aes256 = aes256_enabled()
    changes = []
    for model, column, value in _stored_tokens(db):
        if _is_current(value, aes256):
            continue
        try:
            changes.append((model, column, value, _encrypt(_open(value))))
        except InvalidToken:
            continue
    # Written last and together, so the write lock is held for as short a time as it can be.
    moved = sum(db.query(model).filter(getattr(model, column) == old)
                .update({column: new}, synchronize_session=False)
                for model, column, old, new in changes)
    if changes:
        db.commit()
        global _cache_loaded
        _cache_loaded = False
        logger.info("Re-encrypted %d stored secret(s) as %s.", moved,
                    "AES-256-GCM" if aes256 else "Fernet")
    return moved


def encryption_status(db) -> dict:
    """How the long-lived stored secrets are encrypted now. Counts only."""
    out = {"aes256_enabled": aes256_enabled(), "aes256": 0, "fernet": 0, "unreadable": 0}
    for _model, _column, value in _stored_tokens(db):
        try:
            _open(value)
        except InvalidToken:
            out["unreadable"] += 1
            continue
        out["aes256" if _is_v2(value) else "fernet"] += 1
    return out


def set_aes256(db, enabled: bool) -> int:
    """Switch the format and move everything to it. Another process can write the previous
    format for a few seconds more (_CACHE_TTL_SECONDS); running this again, or the next
    boot, moves what it left."""
    set(AES256_KEY, "1" if enabled else "0")
    return reencrypt_stored_secrets(db)


def start_new_install_post_quantum(db) -> None:
    """Turn on what an existing install switches by hand (AES-256 at rest, post-quantum
    agent signatures) for one with no settings and no users yet: there is no older process,
    stored secret or enrolled agent for either to surprise."""
    from ..database import AppConfig, User
    if db.query(AppConfig.key).first() is None and db.query(User.id).first() is None:
        set(AES256_KEY, "1")
        set("agent_pq_signatures_enabled", "1")


def encrypt_value(value: str) -> str:
    """Encrypt a secret held in a table other than ``app_config``.

    Same key and format as every stored config value, so there is one secret-at-rest
    story and one rotation hazard rather than two. Used by the notification
    endpoints table, whose webhook URLs are themselves bearer credentials.
    """
    return _encrypt(value or "")


def decrypt_value(token: str) -> str:
    """Inverse of :func:`encrypt_value`. Returns the input unchanged when it isn't
    decryptable, matching ``_decrypt`` — a plain-text legacy value still reads."""
    return _decrypt(token or "")


def decrypt_value_strict(token: str, ttl: Optional[int] = None) -> str:
    """Like :func:`decrypt_value`, but RAISES rather than falling back to the input.

    The fallback in ``_decrypt`` is right for reading a config row that predates
    encryption, and wrong wherever the ciphertext is what makes the value trustworthy:
    handing that reader a hand-written plain-text string gets the string back, so
    "it decrypted" stops meaning "we minted it". Callers who need the token's
    authentication — ``storage_chunked``'s upload-session handle is the first — use this.

    ``ttl`` is the token's own age check, in seconds. Both formats stamp every token with
    its mint time, so an expiry needs no field of ours and no clock the caller has to
    trust.
    """
    return _open(token or "", ttl or None)


# ── Cache management ──────────────────────────────────────────────────────────

def _load_cache() -> None:
    """Populate the in-memory cache keyed on (key, workgroup_or_None).

    Workgroup is stored as None in the dict when the DB row's workgroup
    column is NULL. Lookups in get() check (key, workgroup) first, fall
    back to (key, None).
    """
    global _cache, _cache_loaded, _cache_loaded_at
    from ..database import SessionLocal, AppConfig
    db = SessionLocal()
    try:
        rows = db.query(AppConfig).all()
        loaded: dict = {}
        for row in rows:
            wg = getattr(row, "workgroup", None)
            loaded[(row.key, wg)] = _decrypt(row.value) if row.value else ""
        with _cache_lock:
            _cache = loaded
            _cache_loaded = True
            _cache_loaded_at = time.monotonic()
    finally:
        db.close()


def _ensure_loaded() -> None:
    # Cross-worker freshness: even if this worker's cache is "loaded", drop it
    # after _CACHE_TTL_SECONDS so writes from a sibling gunicorn worker (whose
    # invalidate() call only affected its own memory) become visible here.
    if _cache_loaded and (time.monotonic() - _cache_loaded_at) < _CACHE_TTL_SECONDS:
        return
    _load_cache()


def invalidate() -> None:
    """Force full reload from DB on next access."""
    global _cache_loaded
    with _cache_lock:
        _cache_loaded = False
    with _ext_cache_lock:
        _ext_cache.clear()


# ── External reference resolution ─────────────────────────────────────────────

def _is_registered_vault(vault_id: str, backend: str) -> bool:
    """True if a SecretVault row exists for (id=vault_id, backend=backend).

    Used by the multi-vault parser to decide whether the first path segment
    is a vault id or part of the secret name. Cheap: indexed lookup, no
    network. Returns False on any error so a missing/empty table makes the
    parser fall through to legacy single-vault behaviour.
    """
    try:
        from ..database import SessionLocal, SecretVault
        db = SessionLocal()
        try:
            return db.query(SecretVault.id).filter(
                SecretVault.id == vault_id,
                SecretVault.backend == backend,
            ).first() is not None
        finally:
            db.close()
    except Exception:
        return False


def _vault_workgroup(vault_id: str, backend: str) -> str | None:
    """The workstream a registered vault is scoped to, or None (any caller may use it).
    An unreadable registry reads as unscoped, like ``_is_registered_vault``."""
    try:
        from ..database import SessionLocal, SecretVault
        db = SessionLocal()
        try:
            row = db.query(SecretVault.workgroup).filter(
                SecretVault.id == vault_id, SecretVault.backend == backend).first()
            return (row[0] or None) if row else None
        finally:
            db.close()
    except Exception:
        return None


def _vault_allows(vault_id: str | None, backend: str, workgroup: str | None) -> bool:
    """Whether a caller resolving for ``workgroup`` may read through ``vault_id``. A vault
    scoped to a workstream (secret_vault_service) resolves only for that workstream; a
    caller that names none — a global Settings key, a Config-Management run — is refused
    too, so a team's vault is never read on anyone else's behalf."""
    if not vault_id:
        return True
    scope = _vault_workgroup(vault_id, backend)
    return not scope or scope == (workgroup or "").strip().lower()


def _parse_ref(raw: str, backend: str) -> tuple[str | None, str]:
    """Split a reference into (vault_id, secret_ref).

    Returns (None, secret_ref) when the reference uses the legacy
    single-vault shape (no slash, or first segment isn't a registered
    vault). Returns (vault_id, secret_ref) when the first slash-segment
    matches a registered vault for the given backend.
    """
    for prefix, b in _EXT_PREFIXES.items():
        if backend == b:
            stripped = raw[len(prefix):]
            break
    else:
        return None, raw

    if "/" not in stripped:
        return None, stripped

    first, rest = stripped.split("/", 1)
    if _is_registered_vault(first, backend):
        return first, rest
    return None, stripped


def _resolve_external(raw: str, workgroup: str | None = None) -> str:
    """If raw is an external backend reference, fetch and cache the real value.

    ``workgroup`` is the workstream the value is resolved for. A reference into a vault
    scoped to another workstream (or to one, when the caller names none) resolves to ""
    — the same answer as any other failed read — and is logged."""
    for prefix, backend in _EXT_PREFIXES.items():
        if raw.startswith(prefix):
            vault_id, ref = _parse_ref(raw, backend)
            if not _vault_allows(vault_id, backend, workgroup):
                # Nothing from the reference is logged: CodeQL traces the vault id back
                # to the secret reference itself.
                logger.warning("Refused a secret reference into a vault scoped to "
                               "another workstream")
                return ""
            now = time.monotonic()
            cache_key = (raw, vault_id, workgroup)
            with _ext_cache_lock:
                cached = _ext_cache.get(cache_key)
                if cached and cached[1] > now:
                    return cached[0]
            try:
                from .secrets_backend_service import read_sync
                value = read_sync(backend, ref, vault_id=vault_id)
                with _ext_cache_lock:
                    _ext_cache[cache_key] = (value, now + EXT_CACHE_TTL)
                return value
            except Exception as exc:
                logger.error("Failed to resolve external secret %s: %s", raw[:60], exc)
                return ""
    return raw


# ── Public API ────────────────────────────────────────────────────────────────

def get(key: str, default: str = "", workgroup: str | None = None) -> str:
    """Return the stored plaintext value for key, or default if not set.

    Lookup priority:
      1. (key, workgroup) row when workgroup is given
      2. (key, None) — the global row
      3. default

    Transparently resolves external backend references (aws_sm://, azure_kv://,
    gcp_sm://, bt_safe://) — callers see only the actual secret value.

    Community callers should pass workgroup=None (the default); the multi-
    workgroup priority is a prod-multi-tenant feature.
    """
    _ensure_loaded()
    with _cache_lock:
        raw = None
        if workgroup is not None:
            raw = _cache.get((key, workgroup))
        if raw is None:
            raw = _cache.get((key, None), default)
    return _resolve_external(raw, workgroup=workgroup)


def get_fresh(key: str, default: str = "", workgroup: str | None = None) -> str:
    """Like :func:`get`, but reads this one key straight from the DB.

    For a value ANOTHER process wrote seconds ago. get() answers from a snapshot up
    to _CACHE_TTL_SECONDS old, so a row that is definitely in app_config reads back
    as "" for up to five seconds — and the shape that hits is exactly the one that
    matters: the app mints a per-resource secret (``clouddb/<id>/admin``,
    ``cloudfn/<id>/bearer``), commits it, and creates a Job; the job runner claims
    that Job within POLL_INTERVAL (2s) and reads the secret back. The runner's
    snapshot is ALWAYS under 5s old — its supervisor pass re-reads ``worker_policy``
    through this cache every poll — so the read lands inside the stale window most
    of the time and the secret silently comes back empty.

    One indexed single-row SELECT, so it is only worth it where the value is both
    fresh and required. Everything read repeatedly (feature flags, cloud creds)
    should stay on get() and its cache.
    """
    from ..database import SessionLocal, AppConfig
    db = SessionLocal()
    try:
        rows = db.query(AppConfig).filter(AppConfig.key == key).all()
        scoped = {getattr(r, "workgroup", None): r.value for r in rows}
    finally:
        db.close()

    # Same lookup priority as get(): the workgroup row, then the global row.
    found_wg = workgroup if (workgroup is not None and workgroup in scoped) else None
    if found_wg is None and None not in scoped:
        return _resolve_external(default, workgroup=workgroup)
    stored = scoped[found_wg]
    value = _decrypt(stored) if stored else ""
    # Repair the cache under the scope the row actually came from, so a later get()
    # in the same dispatch (the tunnel broker, the Password Safe staging) doesn't go
    # back to reading the stale snapshot this call just worked around.
    with _cache_lock:
        _cache[(key, found_wg)] = value
    return _resolve_external(value, workgroup=workgroup)


def get_raw(key: str, default: str = "", workgroup: str | None = None) -> str:
    """Return the **stored** value for key *without* resolving external references.

    Unlike get(), which transparently resolves aws_sm:// / gcp_sm:// / … to the
    actual secret value, this returns the raw stored string — so callers can tell
    whether a config key holds a literal or a backend reference (and which backend).
    Used by the cloud Ansible runner to require a secret to live in a given cloud's
    store before injecting it via that provider's secret channel."""
    _ensure_loaded()
    with _cache_lock:
        raw = None
        if workgroup is not None:
            raw = _cache.get((key, workgroup))
        if raw is None:
            raw = _cache.get((key, None), default)
    return raw or ""


def get_opt(key: str, workgroup: str | None = None) -> str | None:
    """Return the stored value for key, or None when no row exists at all.

    get() cannot express this: its `default` argument folds "no row" and "a row
    holding an empty string" into the same answer, and get_bool() folds them
    further into the settings/env fallback. A migration that has to tell "the
    operator never touched this flag" (fall through to the config.py default)
    from "the operator deliberately set it to 0" (carry the 0 forward) needs the
    difference. See feature_flag_migration.seed_beyondtrust_split.

    Deliberately does NOT resolve external references, unlike get(): a feature
    flag is never a vault ref, and resolving one here would turn a boot-time
    seed into a network call."""
    _ensure_loaded()
    with _cache_lock:
        if workgroup is not None and (key, workgroup) in _cache:
            return _cache[(key, workgroup)]
        return _cache.get((key, None))


def is_reference(raw: str) -> bool:
    """True if raw is an external secret-backend reference (aws_sm://, azure_kv://,
    gcp_sm://, …) rather than a literal value."""
    return any((raw or "").startswith(p) for p in _EXT_PREFIXES)


def resolve_reference(raw: str, workgroup: str | None = None) -> str:
    """Resolve a raw external-backend reference string to its secret value.

    Unlike get(), which takes a stored config key, this resolves a reference the
    caller already holds (e.g. one a user typed into a form). Non-reference
    strings are returned unchanged. Returns "" if resolution fails."""
    return _resolve_external(raw, workgroup=workgroup)


def describe_reference(raw: str, workgroup: str | None = None):
    """Best-effort last-changed timestamp for an external-backend reference.

    Returns a naive-UTC ``datetime`` (the vault's own last-changed / last-rotated
    date) for an ``aws_sm://`` / ``azure_kv://`` / ``gcp_sm://`` / ``bt_safe://``
    ref, or ``None`` for a non-reference or when the backend can't report it.
    Cached alongside resolved values (same TTL) so staleness checks don't hammer
    the vault. Never raises — the backend describe path fails soft to ``None``.
    """
    for prefix, backend in _EXT_PREFIXES.items():
        if raw.startswith(prefix):
            vault_id, ref = _parse_ref(raw, backend)
            if not _vault_allows(vault_id, backend, workgroup):
                return None
            now = time.monotonic()
            cache_key = ("__desc__", raw, vault_id, workgroup)
            with _ext_cache_lock:
                cached = _ext_cache.get(cache_key)
                if cached and cached[1] > now:
                    return cached[0]
            from .secrets_backend_service import describe_sync
            dt = describe_sync(backend, ref, vault_id=vault_id)
            with _ext_cache_lock:
                _ext_cache[cache_key] = (dt, now + EXT_CACHE_TTL)
            return dt
    return None


def get_bool(key: str, default: bool = False) -> bool:
    """Return a config flag as bool. Stored as '1'/'0' (legacy rows may hold
    'True'/'False' from pre-normalization _write_feature); env-var fallback via settings."""
    val = get(key)
    if val:
        return val.strip().lower() in ("1", "true", "yes", "on")
    # Fall back to settings (env var)
    from ..config import settings
    return bool(getattr(settings, key, default))


def set_if_absent(key: str, value: str) -> bool:
    """Store a global value only when the key has none yet; False when it has one, readable
    or not. For a key two processes may mint at the same moment, where the loser must use
    the winner's instead of replacing it."""
    from sqlalchemy.exc import IntegrityError
    from ..database import SessionLocal, AppConfig
    with SessionLocal() as db:
        row = db.query(AppConfig).filter(AppConfig.key == key,
                                         AppConfig.workgroup.is_(None))
        if row.filter(AppConfig.value != "").first():
            return False
        row.delete(synchronize_session=False)       # a cleared setting is an empty row
        db.add(AppConfig(key=key, value=_encrypt(value)))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return False
    invalidate()
    return True


def set(key: str, value: str, workgroup: str | None = None) -> None:
    """Encrypt and persist a single value; update in-memory cache.

    When workgroup is None, writes/updates the global row. When given,
    writes/updates the workgroup-scoped row, leaving the global one alone.
    """
    _write({key: value}, workgroup)


def set_many(pairs: dict, workgroup: str | None = None) -> None:
    """Encrypt and persist multiple values in one transaction; update cache.

    All pairs land in the same workgroup row-set; call repeatedly with
    different workgroup args if you need to write across scopes.
    """
    _write(pairs, workgroup)


def _write(pairs: dict, workgroup: str | None) -> None:
    """Update each row, or insert it. One retry when an insert loses to another process.

    Two processes can both find a key absent -- the image's two gunicorn workers each run
    the background sweepers, which record their last result here -- and the slower
    insert fails on the primary key. The retry finds the row the other one wrote and
    updates it: last write wins, as it does whenever both rows already exist.
    """
    from sqlalchemy.exc import IntegrityError
    from ..database import SessionLocal, AppConfig
    for attempt in (1, 2):
        db = SessionLocal()
        try:
            for key, value in pairs.items():
                encrypted = _encrypt(value) if value else ""
                q = db.query(AppConfig).filter(AppConfig.key == key)
                if workgroup is None:
                    existing = q.filter(AppConfig.workgroup.is_(None)).first()
                else:
                    existing = q.filter(AppConfig.workgroup == workgroup).first()
                if existing:
                    existing.value = encrypted
                    existing.updated_at = utcnow()
                else:
                    db.add(AppConfig(key=key, value=encrypted, workgroup=workgroup,
                                     updated_at=utcnow()))
            db.commit()
        except IntegrityError:
            db.rollback()
            if attempt == 2:
                raise
            continue
        finally:
            db.close()
        with _cache_lock:
            for k, v in pairs.items():
                _cache[(k, workgroup)] = v
        return


def delete(key: str, workgroup: str | None = None) -> None:
    """Remove a key from app_config (and the in-memory cache). No-op if the
    row isn't present. Used by the Secrets page CRUD when the active backend
    is `database`."""
    from ..database import SessionLocal, AppConfig
    db = SessionLocal()
    try:
        q = db.query(AppConfig).filter(AppConfig.key == key)
        if workgroup is None:
            existing = q.filter(AppConfig.workgroup.is_(None)).first()
        else:
            existing = q.filter(AppConfig.workgroup == workgroup).first()
        if existing:
            db.delete(existing)
            db.commit()
        with _cache_lock:
            _cache.pop((key, workgroup), None)
    finally:
        db.close()


def list_all() -> list[dict]:
    """Return every app_config row as {key, workgroup, updated_at}. Values
    are NOT returned — call get(key, workgroup=...) for individual decrypted
    reads. Used by the Secrets page to enumerate database-backed secrets."""
    from ..database import SessionLocal, AppConfig
    db = SessionLocal()
    try:
        rows = db.query(AppConfig).order_by(AppConfig.key, AppConfig.workgroup).all()
        return [
            {
                "key":        row.key,
                "workgroup":  getattr(row, "workgroup", None),
                "updated_at": row.updated_at.isoformat() if row.updated_at else "",
            }
            for row in rows
        ]
    finally:
        db.close()


# ── Setup state ───────────────────────────────────────────────────────────────

def is_setup_complete() -> bool:
    """True once the setup wizard has been completed. Setup is global —
    workgroup-scoped rows are never consulted here."""
    global _setup_complete
    if _setup_complete is True:
        return True
    _ensure_loaded()
    with _cache_lock:
        result = _cache.get(("setup_complete", None)) == "1"
    if result:
        _setup_complete = True
    return result


def mark_setup_complete() -> None:
    global _setup_complete
    set("setup_complete", "1")
    _setup_complete = True


# ── UI helpers ────────────────────────────────────────────────────────────────

# Every key whose value is a credential. One list for the whole app -- see
# secret_hygiene.SECRET_KEYS for why it replaced four.
from .secret_hygiene import BACKEND_PREFIXES as _VAULT_PREFIXES  # noqa: E402
from .secret_hygiene import SECRET_KEYS as _SECRET_KEYS  # noqa: E402
from ..utils.clock import utcnow

#: What get_all_public() puts in place of a stored secret.
MASK = "••••••••"


def _is_vault_ref(value) -> bool:
    """A pointer into an external vault (``azure_kv://…``) rather than the secret itself.
    Not sensitive, and it is exactly what a config migration should carry, so it is shown."""
    return isinstance(value, str) and any(
        p and value.startswith(p) for p in _VAULT_PREFIXES.values())


def get_all_public() -> dict:
    """Return all GLOBAL config key-value pairs with secrets replaced by
    bullets. Workgroup-scoped rows are intentionally excluded — this helper
    serves the legacy settings UI which is global-only.
    """
    _ensure_loaded()
    with _cache_lock:
        return {
            key: (MASK if key in _SECRET_KEYS and v and not _is_vault_ref(v) else v)
            for (key, wg), v in _cache.items()
            if wg is None and key != "setup_complete"
        }
