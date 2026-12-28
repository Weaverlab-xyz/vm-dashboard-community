"""HashiCorp Vault as a secrets backend (preview): reading KV secrets.

docs/design/identity-and-platform-gaps.md §3.2, slice 1. A ``vault://`` reference
resolves the way the other external references do (``config_service._resolve_external``),
through the ``vault`` entries in ``secrets_backend_service``'s tables::

    vault://[<registered-vault-id>/]<path>[#<field>]

``<path>`` is the full path the Vault CLI takes, mount included (``secret/dashboard/db``).
The mount is found the way the CLI's ``vault kv get`` finds it: by asking
``sys/internal/ui/mounts/<path>``. That answer is also the guard the design note asks for.
Only a ``kv`` mount is read. A path on a credential engine (``aws/creds/…``,
``database/creds/…``) is refused by name, because config_service resolves a reference
on every read and a dynamic engine would mint, and bill, a credential each time.

``#field`` picks one key of the secret. Without it the whole secret comes back as JSON,
which is what the Secrets page's editor expects.

**Writes** (slice 2) put each dashboard secret in a one-field KV secret under
``secrets_vault_path`` and never overwrite a secret the dashboard did not write: see
"Writing" below. That makes Vault a storage backend, a migration target and a place for
Windows administrator passwords like the other stores.

**Dynamic cloud credentials** (slice 4) come from Vault's AWS and Azure secrets engines,
never through a ``vault://`` reference: issuing is billed and audited per call, so it goes
through ``workload_credential_lease``, which keeps one shared lease per cloud and purpose
and re-issues only when it is due. See "Dynamic cloud credentials" below.

**Sign-in.** ``token`` uses a stored token. ``approle`` logs in with a role id and a
stored secret id. ``jwt`` stores nothing: it logs in to Vault's JWT auth method with
``vault.jwt``, the JWT-SVID the dashboard keeps for itself (``dashboard_identity``, with the
Vault audience ticked), which Vault checks against the dashboard's published JWKS. AppRole
and JWT cache the token they get in this process until shortly before its lease ends; a
403 drops it and logs in once more. The stored values are read through config_service,
so they may live in another backend, but never in Vault itself (that would ask Vault for
the key to Vault): such a reference is refused by name.

**The address** is set by an administrator. It must be HTTPS and not this machine, a
link-local address (cloud metadata) or an unroutable one. Private addresses are allowed,
because that is where a Vault cluster normally is. An optional CA certificate is added to
the bundle the dashboard already trusts (``http_ca``); verification is never turned off.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import quote, urlsplit

import httpx

from . import config_service, http_ca

logger = logging.getLogger(__name__)

LABEL = "HashiCorp Vault"
PREFIX = "vault://"
ENABLED = "vault_enabled"
AUTH_TOKEN = "token"
AUTH_APPROLE = "approle"
AUTH_JWT = "jwt"
AUTH_MODES = (AUTH_TOKEN, AUTH_APPROLE, AUTH_JWT)
# Modes that log in and cache the token they get, rather than using a stored one.
_LOGIN_MODES = (AUTH_APPROLE, AUTH_JWT)
# The file dashboard_identity keeps for the Vault audience, in its token directory.
JWT_TOKEN_NAME = "vault.jwt"
SECRET_FIELDS = ("vault_token", "vault_approle_secret_id")

# Engines a reference must never reach: they issue a credential per read.
_KV_TYPES = ("kv", "generic")
_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._@:+=,~-]{1,256}$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9._@:+=,~ -]{1,256}$")
_MOUNT_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
_ADDR_PATH_RE = re.compile(r"^(/[A-Za-z0-9._-]+)*$")
_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")
_HOST_RE = re.compile(r"^[a-z0-9.-]+$")
_BLOCKED_HOSTS = ("localhost", "localhost.localdomain", "ip6-localhost")

_TIMEOUT_S = 15.0
_MOUNT_CACHE_S = 300.0
# Log in again this long before the lease Vault gave the token ends.
_TOKEN_MARGIN_S = 30.0

# Tests replace this with an httpx.MockTransport.
transport: Optional[httpx.BaseTransport] = None

_lock = threading.Lock()
_tokens: dict = {}   # sign-in key -> (token, expires_monotonic)
_mounts: dict = {}   # (addr, namespace, path) -> (mount, kv_version, expires_monotonic)


class VaultError(Exception):
    """Vault could not answer. The message names the cause and never carries a secret."""


# ── settings ──────────────────────────────────────────────────────────────────

def enabled() -> bool:
    return config_service.get_bool(ENABLED)


def _cfg(key: str, default: str = "") -> str:
    val = config_service.get_raw(key)
    if val:
        return str(val).strip()
    from ..config import settings
    return str(getattr(settings, key, "") or default).strip()


def auth_mode() -> str:
    return (_cfg("vault_auth_mode") or AUTH_TOKEN).lower()


def valid_mount(mount: str) -> bool:
    return bool(_MOUNT_RE.match(mount)) and ".." not in mount.split("/")


def jwt_audience() -> str:
    """The ``aud`` of ``vault.jwt``: the setting, else the Vault address, so a token minted
    for this Vault names it and no other Vault's role can be bound to accept it by default."""
    return _cfg("vault_jwt_audience") or _cfg("vault_addr")


def _identity_ready() -> bool:
    from . import dashboard_identity
    return dashboard_identity.enabled() and config_service.get_bool(
        dashboard_identity.AUD_VAULT)


def jwt_token_path() -> str:
    from . import dashboard_identity
    return os.path.join(dashboard_identity.token_dir(), JWT_TOKEN_NAME)


def _host_refusal(host: str) -> str:
    if not host or not _HOST_RE.match(host):
        return "not a host name or IP address"
    if host in _BLOCKED_HOSTS or host.endswith(".localhost"):
        return "this machine"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast \
            or ip.is_reserved:
        return "a loopback, link-local or unroutable address"
    return ""


def normalize_addr(addr: str) -> str:
    """The Vault address as it is stored: ``https://host[:port][/path]``, no trailing
    slash and no ``/v1``. Raises VaultError naming what is wrong."""
    raw = (addr or "").strip().rstrip("/")
    if raw.endswith("/v1"):
        raw = raw[:-3]
    parts = urlsplit(raw)
    if parts.scheme != "https":
        raise VaultError("The Vault address must start with https://.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise VaultError("The Vault address takes no user name, query or fragment.")
    host = (parts.hostname or "").lower()
    why = _host_refusal(host)
    if why.startswith("not "):
        raise VaultError("The Vault address needs a host name or IP address.")
    if why:
        raise VaultError(f"The Vault address's host is {why}, which the dashboard does not "
                         "send its Vault token to.")
    try:
        port = parts.port
    except ValueError as exc:
        raise VaultError("The Vault address has an invalid port.") from exc
    if not _ADDR_PATH_RE.match(parts.path or ""):
        raise VaultError("The Vault address's path may hold only letters, digits, "
                         "dots, dashes and underscores.")
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc += f":{port}"
    return f"https://{netloc}{parts.path or ''}"


def valid_namespace(ns: str) -> bool:
    return not ns or (bool(_NAMESPACE_RE.match(ns)) and ".." not in ns.split("/"))


def missing_settings() -> list:
    """The settings Test and a read need that are blank, by their panel labels."""
    out = []
    if not _cfg("vault_addr"):
        out.append("the Vault address")
    if auth_mode() == AUTH_APPROLE:
        if not _cfg("vault_approle_role_id"):
            out.append("the AppRole role ID")
        if not config_service.get_raw("vault_approle_secret_id"):
            out.append("the AppRole secret ID")
    elif auth_mode() == AUTH_JWT:
        if not _cfg("vault_jwt_role"):
            out.append("the JWT role")
        if not _identity_ready():
            out.append("the dashboard's SPIFFE identity with the Vault audience ticked "
                       "(Settings → SPIFFE and SPIRE)")
    elif not config_service.get_raw("vault_token"):
        out.append("the Vault token")
    return out


def configured() -> bool:
    return not missing_settings()


def _stored_secret(key: str) -> str:
    """A stored sign-in secret, resolved through any backend but Vault itself."""
    raw = config_service.get_raw(key)
    if raw.startswith(PREFIX):
        raise VaultError(
            "The dashboard signs in to Vault with this value, so it cannot itself be a "
            "vault:// reference. Store it in the database or another backend.")
    return config_service.get(key)


def reset() -> None:
    """Forget cached tokens and mounts, and resolved values. Called on a settings save."""
    with _lock:
        _tokens.clear()
        _mounts.clear()
    with config_service._ext_cache_lock:
        config_service._ext_cache.clear()


# ── HTTP ──────────────────────────────────────────────────────────────────────

def _verify():
    pem = _cfg("vault_ca_cert")
    bundle = http_ca.verify()
    if not pem:
        return bundle
    ctx = ssl.create_default_context(cafile=bundle if isinstance(bundle, str) else None)
    try:
        ctx.load_verify_locations(cadata=pem)
    except (ssl.SSLError, ValueError) as exc:
        raise VaultError("The Vault CA certificate is not a PEM certificate.") from exc
    return ctx


def _client() -> httpx.Client:
    if transport is not None:
        return httpx.Client(transport=transport, timeout=_TIMEOUT_S)
    return httpx.Client(verify=_verify(), timeout=_TIMEOUT_S)


def _addr_for(vault_id: Optional[str]) -> str:
    if vault_id:
        from ..database import SessionLocal, SecretVault
        db = SessionLocal()
        try:
            row = db.query(SecretVault).filter(
                SecretVault.id == vault_id, SecretVault.backend == "vault").first()
        finally:
            db.close()
        if row is None:
            raise VaultError(f"No Vault is registered as '{vault_id}'.")
        return normalize_addr(row.endpoint)
    addr = _cfg("vault_addr")
    if not addr:
        raise VaultError("Set the Vault address under Settings → Preview → HashiCorp Vault.")
    return normalize_addr(addr)


def _errors(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except ValueError:
        return ""
    errs = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errs, list):
        return ""
    # Vault folds several errors into one string: "2 errors occurred:\n\t* a\n\t* b\n\n".
    parts = []
    for err in errs:
        for line in str(err or "").splitlines():
            line = line.strip().lstrip("*").strip()
            if line and not re.match(r"^\d+ errors? occurred:?$", line) and line not in parts:
                parts.append(line)
    return "; ".join(parts)[:300]


def _hint(status: int, what: str) -> str:
    if status == 403:
        return (f"{what} was refused (HTTP 403): the token has no policy that allows it, "
                "or it has expired")
    if status == 404:
        return f"{what} was not found (HTTP 404)"
    if status == 503:
        return f"{what} failed (HTTP 503): Vault is sealed or in standby"
    if status == 429:
        return f"{what} was rate-limited by Vault (HTTP 429)"
    if status == 412:
        return f"{what} failed (HTTP 412): a performance standby has not caught up yet"
    return f"{what} failed (HTTP {status})"


def _call(method: str, addr: str, path: str, token: str = "", body=None,
          what: str = "The request") -> httpx.Response:
    headers = {"X-Vault-Request": "true"}
    if token:
        headers["X-Vault-Token"] = token
    ns = _cfg("vault_namespace").strip("/")
    if ns:
        if not valid_namespace(ns):
            raise VaultError("The Vault namespace may hold only letters, digits, dots, "
                             "dashes, underscores and slashes.")
        headers["X-Vault-Namespace"] = ns
    url = f"{addr}/v1/{path}"
    try:
        with _client() as client:
            return client.request(method, url, headers=headers, json=body)
    except httpx.HTTPError as exc:
        host = urlsplit(addr).hostname or addr
        if "CERTIFICATE_VERIFY_FAILED" in str(exc):
            raise VaultError(
                f"{LABEL} at {host} presented a certificate this dashboard does not trust. "
                "Paste the CA certificate that signed it into the Vault settings.") from exc
        raise VaultError(f"{LABEL} at {host} could not be reached "
                         f"({exc.__class__.__name__}).") from exc


def _fail(resp: httpx.Response, what: str) -> VaultError:
    detail = _errors(resp)
    msg = f"{LABEL}: {_hint(resp.status_code, what)}"
    return VaultError(f"{msg} — {detail}" if detail else msg)


# ── sign-in ───────────────────────────────────────────────────────────────────

def _signin_key(addr: str) -> tuple:
    if auth_mode() == AUTH_JWT:
        return (addr, _cfg("vault_namespace"), AUTH_JWT, _cfg("vault_jwt_mount"),
                _cfg("vault_jwt_role"))
    return (addr, _cfg("vault_namespace"), auth_mode(), _cfg("vault_approle_mount"),
            _cfg("vault_approle_role_id"))


def _lease(auth: dict, how: str) -> tuple:
    token = auth.get("client_token") or ""
    if not token:
        raise VaultError(f"{LABEL}: the {how} sign-in returned no token.")
    lease = auth.get("lease_duration") or 0
    life = float(lease) if lease else 3600.0
    return token, time.monotonic() + max(5.0, life - _TOKEN_MARGIN_S)


def _approle_login(addr: str) -> tuple:
    mount = (_cfg("vault_approle_mount") or "approle").strip("/")
    if not valid_mount(mount):
        raise VaultError("The AppRole mount may hold only letters, digits, dots, dashes, "
                         "underscores and slashes.")
    role_id = _cfg("vault_approle_role_id")
    secret_id = _stored_secret("vault_approle_secret_id")
    if not role_id or not secret_id:
        raise VaultError("AppRole sign-in needs a role ID and a secret ID.")
    resp = _call("POST", addr, f"auth/{mount}/login",
                 body={"role_id": role_id, "secret_id": secret_id},
                 what="The AppRole sign-in")
    if resp.status_code >= 400:
        if resp.status_code in (400, 403):
            detail = _errors(resp)
            raise VaultError(
                f"{LABEL}: the AppRole sign-in was refused (HTTP {resp.status_code}): the "
                "role ID or secret ID is wrong, the secret ID has expired or been used up, "
                f"or a CIDR binding excludes this host" + (f" — {detail}" if detail else ""))
        raise _fail(resp, "The AppRole sign-in")
    return _lease((resp.json() or {}).get("auth") or {}, "AppRole")


def _jwt_login(addr: str) -> tuple:
    """Log in with ``vault.jwt``. The file is re-read on every login: dashboard_identity
    re-mints it every few minutes, and a copy held here would be the stale one."""
    from . import dashboard_identity
    mount = (_cfg("vault_jwt_mount") or "jwt").strip("/")
    if not valid_mount(mount):
        raise VaultError("The JWT mount may hold only letters, digits, dots, dashes, "
                         "underscores and slashes.")
    role = _cfg("vault_jwt_role")
    if not role:
        raise VaultError("JWT sign-in needs the name of the Vault role that trusts this "
                         "dashboard.")
    if not _identity_ready():
        raise VaultError(
            "JWT sign-in uses the dashboard's own SPIFFE identity. Turn it on and tick the "
            "Vault audience under Settings → SPIFFE and SPIRE.")
    path = jwt_token_path()
    try:
        with open(path, encoding="ascii") as fh:
            jwt = fh.read().strip()
    except (OSError, ValueError):
        jwt = ""
    claims = dashboard_identity.claims(jwt) if jwt else {}
    if not claims:
        raise VaultError(
            f"{LABEL}: there is no SPIFFE token at {path} yet. The dashboard writes it within "
            "a minute of the Vault audience being ticked; the SPIFFE and SPIRE panel shows "
            "why it has not, if it has not.")
    aud = claims.get("aud")
    if jwt_audience() not in (aud if isinstance(aud, list) else [aud]):
        raise VaultError(
            f"{LABEL}: {path} was minted for {aud!r}, not {jwt_audience()!r}. The audience "
            "changed; the token is re-minted within a minute.")
    resp = _call("POST", addr, f"auth/{_quote(mount)}/login", body={"role": role, "jwt": jwt},
                 what="The JWT sign-in")
    if resp.status_code >= 400:
        if resp.status_code in (400, 403):
            detail = _errors(resp)
            raise VaultError(
                f"{LABEL}: the JWT sign-in was refused (HTTP {resp.status_code}). Check that "
                f"the role exists on auth/{mount}, that its bound_audiences holds "
                f"{jwt_audience()!r} and its bound_subject is {claims.get('sub')!r}, and that "
                "Vault can fetch this dashboard's JWKS" + (f" — {detail}" if detail else ""))
        raise _fail(resp, "The JWT sign-in")
    return _lease((resp.json() or {}).get("auth") or {}, "JWT")


def _token(addr: str, *, fresh: bool = False) -> str:
    if auth_mode() not in _LOGIN_MODES:
        if auth_mode() != AUTH_TOKEN:
            raise VaultError(f"Unknown Vault sign-in method {auth_mode()!r}; use token, "
                             "approle or jwt.")
        token = _stored_secret("vault_token")
        if not token:
            raise VaultError("Set the Vault token under Settings → Preview → HashiCorp Vault.")
        return token
    key = _signin_key(addr)
    now = time.monotonic()
    with _lock:
        cached = _tokens.get(key)
    if cached and cached[1] > now and not fresh:
        return cached[0]
    token, expires = (_jwt_login(addr) if auth_mode() == AUTH_JWT
                      else _approle_login(addr))
    with _lock:
        _tokens[key] = (token, expires)
    return token


def _authed(method: str, addr: str, path: str, what: str, body=None) -> httpx.Response:
    """One call with the dashboard's token; on AppRole or JWT a 403 signs in once more."""
    resp = _call(method, addr, path, _token(addr), body=body, what=what)
    if resp.status_code == 403 and auth_mode() in _LOGIN_MODES:
        resp = _call(method, addr, path, _token(addr, fresh=True), body=body, what=what)
    return resp


# ── references ────────────────────────────────────────────────────────────────

def parse_ref(ref: str) -> tuple:
    """``(path, field)`` of a reference with the prefix and any vault id removed."""
    path, _, field = (ref or "").strip().partition("#")
    path = path.strip().strip("/")
    if not path:
        raise VaultError("A vault:// reference needs a path, such as secret/app/db.")
    segments = path.split("/")
    for seg in segments:
        if seg in (".", "..") or not _SEGMENT_RE.match(seg):
            raise VaultError("A vault:// path may hold only letters, digits and . _ @ : + = , ~ - "
                             "between slashes, and no . or .. segment.")
    if len(segments) < 2:
        raise VaultError("A vault:// path names the mount and the secret, such as "
                         "secret/app/db.")
    if field and not _FIELD_RE.match(field):
        raise VaultError("The #field of a vault:// reference may hold only letters, digits, "
                         "spaces and . _ @ : + = , ~ -.")
    return path, field


def _quote(path: str) -> str:
    return "/".join(quote(s, safe="") for s in path.split("/"))


def _mount(addr: str, path: str, *, root_ok: bool = False) -> tuple:
    """``(mount, kv_version, rest)`` for a full path; refuses anything but a KV mount.
    ``root_ok`` allows a path that is the mount itself (a listing's base)."""
    key = (addr, _cfg("vault_namespace"), path)
    now = time.monotonic()
    with _lock:
        hit = _mounts.get(key)
    if hit and hit[2] > now:
        mount, version = hit[0], hit[1]
    else:
        resp = _authed("GET", addr, f"sys/internal/ui/mounts/{_quote(path)}",
                       "Finding the mount")
        if resp.status_code >= 400:
            if resp.status_code == 403:
                raise VaultError(
                    f"{LABEL}: finding the mount for {path} was refused (HTTP 403). The "
                    "token needs a policy that allows reading this path; Vault answers "
                    "this lookup only for paths the token can use.")
            raise _fail(resp, f"Finding the mount for {path}")
        data = (resp.json() or {}).get("data") or {}
        mtype = str(data.get("type") or "")
        mount = str(data.get("path") or "").strip("/")
        if mtype not in _KV_TYPES:
            raise VaultError(
                f"{LABEL}: {path} is on a {mtype or 'non-KV'} engine at {mount or '?'}/, not "
                "a KV store. vault:// reads only KV secrets: a reference is read whenever "
                "its value is needed, and a credential engine would issue a new credential "
                "every time.")
        version = str((data.get("options") or {}).get("version") or "1")
        with _lock:
            _mounts[key] = (mount, version, now + _MOUNT_CACHE_S)
    rest = path[len(mount) + 1:] if path.startswith(mount + "/") else ""
    if not mount or (not rest and not (root_ok and path == mount)):
        raise VaultError(f"{LABEL}: {path} names a mount, not a secret in it.")
    return mount, version, rest


def _data_path(mount: str, version: str, rest: str) -> str:
    return (f"{_quote(mount)}/data/{_quote(rest)}" if version == "2"
            else f"{_quote(mount)}/{_quote(rest)}")


def _kv_get(addr: str, path: str, *, missing_ok: bool = False) -> tuple:
    """``(data, current_version)`` of the secret at ``path``; ``(None, 0)`` when absent
    and ``missing_ok``. ``current_version`` is 0 on KV v1, which has no versions."""
    mount, version, rest = _mount(addr, path)
    resp = _authed("GET", addr, _data_path(mount, version, rest), f"Reading {path}")
    if resp.status_code == 404:
        try:
            body = resp.json() or {}
        except ValueError:
            body = {}
        meta = ((body.get("data") or {}) if isinstance(body, dict) else {})
        meta = (meta.get("metadata") or {}) if isinstance(meta, dict) else {}
        if meta.get("deletion_time") or meta.get("destroyed"):
            if missing_ok:
                return None, int(meta.get("version") or 0)
            raise VaultError(f"{LABEL}: the latest version of {path} has been deleted.")
        if missing_ok:
            return None, 0
        raise VaultError(f"{LABEL}: no secret at {path}.")
    if resp.status_code >= 400:
        raise _fail(resp, f"Reading {path}")
    body = (resp.json() or {}).get("data") or {}
    current = 0
    data = body
    if version == "2":
        data = body.get("data") or {}
        current = int((body.get("metadata") or {}).get("version") or 0)
    if not isinstance(data, dict):
        raise VaultError(f"{LABEL}: {path} did not hold a key/value secret.")
    return data, current


def _kv_read(addr: str, ref: str) -> tuple:
    path, field = parse_ref(ref)
    data, _ = _kv_get(addr, path)
    return path, field, data


def read(ref: str, vault_id: Optional[str] = None) -> str:
    """The value a reference points at: one field, or the whole secret as JSON."""
    if not enabled():
        raise VaultError(f"{LABEL} is a preview feature and is turned off.")
    addr = _addr_for(vault_id)
    path, field, data = _kv_read(addr, ref)
    if not field:
        return json.dumps(data)
    if field not in data:
        raise VaultError(f"{LABEL}: {path} has no field '{field}'.")
    value = data[field]
    return value if isinstance(value, str) else json.dumps(value)


def _parse_time(value) -> Optional[datetime]:
    """Vault's RFC 3339 times carry nanoseconds; Python takes six digits."""
    if not isinstance(value, str) or not value:
        return None
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", value)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    tz = "+00:00" if m.group(3) == "Z" else m.group(3)
    try:
        dt = datetime.fromisoformat(f"{m.group(1)}{frac}{tz}")
    except ValueError:
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def describe(ref: str, vault_id: Optional[str] = None) -> Optional[datetime]:
    """When the secret last changed (KV v2 metadata), or None. KV v1 keeps no dates."""
    if not enabled():
        return None
    addr = _addr_for(vault_id)
    path, _ = parse_ref(ref)
    mount, version, rest = _mount(addr, path)
    if version != "2":
        return None
    resp = _authed("GET", addr, f"{_quote(mount)}/metadata/{_quote(rest)}",
                   f"Reading the metadata of {path}")
    if resp.status_code >= 400:
        return None
    data = (resp.json() or {}).get("data") or {}
    return _parse_time(data.get("updated_time") or data.get("created_time"))


# ── Writing (the Secrets page and migration) ──────────────────────────────────
#
# The dashboard writes each of its own secrets as a one-field KV secret,
# ``<secrets_vault_path>/<key>`` with the value under ``value``, and stores the reference
# ``vault://<path>/<key>#value``. Writes go only to KV mounts (``_mount`` refuses the
# rest), and never over a secret the dashboard did not write: one that holds any field
# but ``value`` is refused. A secret in the dashboard's shape is replaced, since a
# fixed-name secret (an adapter's token) is written again when the adapter is paired
# again; on KV v2 the old value stays as an earlier version. Every KV v2 write uses
# check-and-set at the version the dashboard read (0 for a new secret), so a change made
# in Vault meanwhile is refused rather than lost. KV v1 has no check-and-set: the same
# rules are applied by reading first, which leaves a short race.

WRITE_FIELD = "value"
DEFAULT_PATH = "secret/dashboard"
_CAS_MISMATCH = "check-and-set parameter did not match"


def base_path() -> str:
    """Where new secrets are written, mount included; checked like a reference path."""
    raw = (_cfg("secrets_vault_path") or DEFAULT_PATH).strip().strip("/")
    return valid_base_path(raw)


def valid_base_path(raw: str) -> str:
    raw = (raw or "").strip().strip("/")
    if not raw:
        raise VaultError("The Vault path for new secrets is blank; set one such as "
                         "secret/dashboard.")
    for seg in raw.split("/"):
        if seg in (".", "..") or not _SEGMENT_RE.match(seg):
            raise VaultError("The Vault path for new secrets may hold only letters, digits "
                             "and . _ @ : + = , ~ - between slashes.")
    return raw


def _key_path(key: str) -> str:
    key = (key or "").strip().strip("/")
    segs = key.split("/") if key else []
    if not segs or any(s in (".", "..") or not _SEGMENT_RE.match(s) for s in segs):
        raise VaultError("A secret name may hold only letters, digits and . _ @ : + = , ~ -.")
    return f"{base_path()}/{key}"


def ref_for(key: str) -> str:
    """The reference :func:`write` returns for ``key``, without the ``vault://`` prefix."""
    return f"{_key_path(key)}#{WRITE_FIELD}"


def _need_writes() -> str:
    if not enabled():
        raise VaultError(f"{LABEL} is a preview feature and is turned off.")
    return _addr_for(None)


def _put(addr: str, path: str, data: dict, cas: Optional[int], what: str) -> None:
    mount, version, rest = _mount(addr, path)
    body: dict = {"data": data} if version == "2" else dict(data)
    if version == "2" and cas is not None:
        body["options"] = {"cas": cas}
    resp = _authed("POST", addr, _data_path(mount, version, rest), what, body=body)
    if resp.status_code < 400:
        return
    if resp.status_code == 400 and _CAS_MISMATCH in _errors(resp):
        raise VaultError(
            f"{LABEL}: {path} changed in Vault after the dashboard read it, so the write was "
            "refused. Reload it and try again.")
    if resp.status_code == 403:
        raise VaultError(
            f"{LABEL}: {what.lower()} was refused (HTTP 403). The token's policy needs "
            f"create and update on {mount}/{'data/' if version == '2' else ''}{rest}.")
    raise _fail(resp, what)


def write(key: str, value: str) -> str:
    """Create ``<secrets_vault_path>/<key>`` holding ``value``; return its reference."""
    addr = _need_writes()
    path = _key_path(key)
    want = {WRITE_FIELD: value}
    existing, ver = _kv_get(addr, path, missing_ok=True)
    if existing is None and ver:
        raise VaultError(
            f"{LABEL}: {path} exists in Vault with its latest version deleted. Undelete it, "
            "or delete it permanently (vault kv metadata delete), before writing here.")
    if existing is not None:
        if existing == want:
            return f"{path}#{WRITE_FIELD}"
        # A fixed-name secret (an adapter's token, say) is written again with a new value
        # when the adapter is paired again, as every backend allows. Only a secret in the
        # dashboard's own shape, the one field `value`, is replaced; on KV version 2 the
        # old value stays as an earlier version. Anything else belongs to someone else.
        if set(existing) != {WRITE_FIELD}:
            raise VaultError(
                f"{LABEL}: {path} already exists in Vault with other fields "
                f"({', '.join(sorted(existing))}). The dashboard does not overwrite a secret "
                "it did not write; remove it in Vault or change the path for new secrets.")
    try:
        _put(addr, path, want, ver if existing is not None else 0, f"Writing {path}")
    except VaultError as exc:
        if "changed in Vault" not in str(exc):
            raise
        # Created or changed between the read and the write: the check-and-set caught it.
        raise VaultError(f"{LABEL}: {path} changed in Vault while the dashboard was "
                         "writing it; nothing was overwritten. Try again.") from exc
    logger.info("Vault: %s secret %s", "replaced" if existing is not None else "wrote", path)
    return f"{path}#{WRITE_FIELD}"


def update(ref: str, value: str) -> str:
    """Write ``value`` to the secret already at ``ref``. With ``#field`` only that field
    changes; without one, ``value`` is a JSON object that replaces the secret's fields."""
    addr = _need_writes()
    path, field = parse_ref(ref)
    data, current = _kv_get(addr, path)
    if field:
        new = dict(data)
        new[field] = value
    else:
        try:
            new = json.loads(value)
        except ValueError:
            new = None
        if not isinstance(new, dict) or not all(isinstance(k, str) for k in new):
            raise VaultError(f"{LABEL}: {path} is a whole secret, so its new value must be a "
                             'JSON object of fields, such as {"password": "…"}.')
    _put(addr, path, new, current or None, f"Updating {path}")
    logger.info("Vault: updated secret %s", path)
    return ref


def delete(ref: str) -> None:
    """Delete the secret at ``ref``, every version of it on KV v2. A ``#field`` reference
    deletes the secret only when that is its one field, never a secret holding others."""
    addr = _need_writes()
    path, field = parse_ref(ref)
    data, ver = _kv_get(addr, path, missing_ok=True)
    if data is None and not ver:
        return
    if field and data is not None and set(data) - {field}:
        raise VaultError(f"{LABEL}: {path} holds other fields besides '{field}', so it was "
                         "not deleted. Delete it in Vault if that is what you want.")
    mount, version, rest = _mount(addr, path)
    api = (f"{_quote(mount)}/metadata/{_quote(rest)}" if version == "2"
           else f"{_quote(mount)}/{_quote(rest)}")
    resp = _authed("DELETE", addr, api, f"Deleting {path}")
    if resp.status_code == 403:
        raise VaultError(
            f"{LABEL}: deleting {path} was refused (HTTP 403). The token's policy needs "
            f"delete on {mount}/{'metadata/' if version == '2' else ''}{rest}.")
    if resp.status_code >= 400:
        raise _fail(resp, f"Deleting {path}")
    logger.info("Vault: deleted secret %s", path)


_LIST_MAX = 500
_LIST_DEPTH = 6


def list_secrets() -> list:
    """The secrets under the path for new secrets, folders followed, at most 500."""
    addr = _need_writes()
    base = base_path()
    mount, version, rest = _mount(addr, base, root_ok=True)
    out: list = []
    pending = [(rest, 0)]
    while pending and len(out) < _LIST_MAX:
        folder, depth = pending.pop(0)
        api = (f"{_quote(mount)}/metadata/" if version == "2" else f"{_quote(mount)}/")
        if folder:
            api += f"{_quote(folder)}/"
        resp = _authed("LIST", addr, api, f"Listing {mount}/{folder}")
        if resp.status_code == 404:
            continue
        if resp.status_code == 403:
            raise VaultError(
                f"{LABEL}: listing {mount}/{folder} was refused (HTTP 403). The token's "
                f"policy needs list on {mount}/{'metadata/' if version == '2' else ''}"
                f"{folder}.")
        if resp.status_code >= 400:
            raise _fail(resp, f"Listing {mount}/{folder}")
        for key in ((resp.json() or {}).get("data") or {}).get("keys") or []:
            key = str(key)
            child = f"{folder}/{key}".strip("/") if folder else key.strip("/")
            if key.endswith("/"):
                if depth + 1 < _LIST_DEPTH:
                    pending.append((child, depth + 1))
                continue
            full = f"{mount}/{child}"
            out.append({"name": full[len(base) + 1:] if full.startswith(base + "/") else full,
                        "description": "", "updated_at": "", "ref": full})
            if len(out) >= _LIST_MAX:
                break
    return out


# ── Dynamic cloud credentials ────────────────────────────────────────────────
#
# Vault's AWS and Azure secrets engines as an issuer for workload_credential_lease, beside
# BeyondTrust Workload Credentials. The lease store decides when to issue and keeps the
# result; this section only issues and revokes. Results have the shape
# workload_credentials_service.generate returns, so the store and every consumer of a
# lease (boto3, Terraform, Packer, the Azure SDK) are unchanged.
#
# AWS: only the STS credential types (assumed_role, federation_token), whose credential
# carries a session token and expires by itself. An iam_user role creates an IAM user per
# issue, whose key takes seconds to work and which lives until Vault revokes it; such a
# credential is revoked at once and refused. Azure: a service principal secret; Vault does
# not return the tenant, so it is the dashboard's own azure_tenant_id.

DYNAMIC_CLOUDS = ("aws", "azure")
# Lease ids from Vault are stored with this prefix, so a revoke goes to whichever issuer
# issued the lease even after the operator switches a cloud from one to the other.
LEASE_PREFIX = "vault:"
_DEFAULT_LEASE_S = 3600
_ROLE_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def dynamic_enabled(cloud: str) -> bool:
    """Whether ``cloud``'s leases come from Vault: the preview and the cloud's own flag."""
    return (cloud in DYNAMIC_CLOUDS and enabled()
            and config_service.get_bool(f"vault_{cloud}_dynamic_enabled"))


def dynamic_role(cloud: str, purpose: str) -> str:
    """The Vault role for ``purpose``; a blank read-only role falls back to the main one,
    as a blank read-only dynamic secret does on Workload Credentials."""
    if purpose == "readonly":
        return _cfg(f"vault_{cloud}_readonly_role") or _cfg(f"vault_{cloud}_role")
    return _cfg(f"vault_{cloud}_role")


def valid_role(role: str) -> bool:
    return bool(_ROLE_RE.match(role))


def has_readonly_role(cloud: str) -> bool:
    return bool(_cfg(f"vault_{cloud}_readonly_role"))


def _engine_mount(cloud: str) -> str:
    mount = (_cfg(f"vault_{cloud}_mount") or cloud).strip("/")
    if not valid_mount(mount):
        raise VaultError(f"The Vault {cloud.upper()} mount may hold only letters, digits, "
                         "dots, dashes, underscores and slashes.")
    return mount


def _check_engine(addr: str, cloud: str, mount: str, role: str) -> None:
    """Refuse a path that is not on the cloud's engine before issuing anything from it."""
    path = f"{mount}/creds/{role}"
    resp = _authed("GET", addr, f"sys/internal/ui/mounts/{_quote(path)}",
                   f"Finding the mount for {path}")
    if resp.status_code == 403:
        raise VaultError(f"{LABEL}: finding the mount for {path} was refused (HTTP 403). The "
                         f"token's policy needs read on {path}.")
    if resp.status_code >= 400:
        raise _fail(resp, f"Finding the mount for {path}")
    data = (resp.json() or {}).get("data") or {}
    kind = data.get("type") or "unknown"
    if kind != cloud:
        raise VaultError(f"{LABEL}: {mount}/ is a {kind} engine, not Vault's {cloud.upper()} "
                         f"secrets engine. Set the {cloud.upper()} mount to where it is "
                         "enabled.")


def issue(cloud: str, role: str) -> dict:
    """Issue a credential from ``<mount>/creds/<role>``. **Each call is a new credential**,
    so only workload_credential_lease calls this, and only when a lease is due."""
    if not enabled():
        raise VaultError(f"{LABEL} is a preview feature and is turned off.")
    if cloud not in DYNAMIC_CLOUDS:
        raise VaultError(f"{LABEL} issues dynamic credentials for AWS and Azure only.")
    if not role or not valid_role(role):
        raise VaultError(f"Set the Vault {cloud.upper()} role: the name of a role on its "
                         "secrets engine, letters, digits and . _ - only.")
    tenant = ""
    if cloud == "azure":
        tenant = (config_service.get("azure_tenant_id") or "").strip()
        if not tenant:
            raise VaultError("Vault does not return the Azure tenant with a credential. Set "
                             "the tenant ID under the Azure settings first.")
    addr = _addr_for(None)
    mount = _engine_mount(cloud)
    _check_engine(addr, cloud, mount, role)
    path = f"{mount}/creds/{role}"
    resp = _authed("GET", addr, f"{_quote(mount)}/creds/{_quote(role)}",
                   f"Issuing a credential from {path}")
    if resp.status_code == 403:
        raise VaultError(f"{LABEL}: issuing a credential from {path} was refused (HTTP 403). "
                         f"The token's policy needs read on {path}.")
    if resp.status_code >= 400:
        raise _fail(resp, f"Issuing a credential from {path}")
    body = resp.json() or {}
    data = body.get("data") or {}
    lease_id = str(body.get("lease_id") or "")
    lease_s = int(body.get("lease_duration") or 0) or _DEFAULT_LEASE_S
    if cloud == "aws":
        session = data.get("session_token") or data.get("security_token")
        if not session:
            # An iam_user role: Vault has just created an IAM user. Revoke it now rather
            # than leave a long-lived key no lease will ever refresh.
            try:
                revoke_lease(LEASE_PREFIX + lease_id)
            except VaultError as exc:
                logger.warning("Vault: could not revoke an iam_user credential: %s", exc)
            raise VaultError(
                f"{LABEL}: {path} issued a credential with no session token, so it is an "
                "iam_user role. Use an assumed_role or federation_token role; the user it "
                "created has been revoked.")
        values = {"access_key_id": data.get("access_key"),
                  "secret_access_key": data.get("secret_key"),
                  "session_token": session}
    else:
        values = {"client_id": data.get("client_id"),
                  "client_secret": data.get("client_secret"),
                  "tenant_id": tenant, "key_id": ""}
    absent = [k for k, v in values.items() if not v and k != "key_id"]
    if absent:
        raise VaultError(f"{LABEL}: the credential from {path} is missing "
                         f"{', '.join(absent)}.")
    expires = (datetime.now(timezone.utc).replace(tzinfo=None)
               + timedelta(seconds=lease_s))
    # The path, never the result: a lease id is a handle on a live credential.
    logger.info("Vault: issued a %s credential from %s", cloud, path)
    return {"values": values, "lease_id": LEASE_PREFIX + lease_id if lease_id else "",
            "expires_at": expires}


def revoke_lease(lease_id: str) -> None:
    """Revoke a lease this module issued (``vault:<id>``); Vault then deletes the Azure
    secret or IAM user behind it. An STS lease has nothing to delete and revokes cleanly."""
    if not lease_id.startswith(LEASE_PREFIX) or len(lease_id) == len(LEASE_PREFIX):
        raise VaultError(f"{LABEL}: not a Vault lease.")
    addr = _addr_for(None)
    resp = _authed("PUT", addr, "sys/leases/revoke",
                   "Revoking a lease", body={"lease_id": lease_id[len(LEASE_PREFIX):]})
    if resp.status_code == 403:
        raise VaultError(f"{LABEL}: revoking a lease was refused (HTTP 403). The token's "
                         "policy needs update on sys/leases/revoke.")
    if resp.status_code >= 400:
        raise _fail(resp, "Revoking a lease")


# ── Test ──────────────────────────────────────────────────────────────────────

def test_connection() -> dict:
    """Sign in and look the token up: proves the address, the CA, the namespace and the
    credential together, and reports the token's policies. Reads no secret."""
    if not enabled():
        raise VaultError(f"{LABEL} is a preview feature and is turned off.")
    missing = missing_settings()
    if missing:
        raise VaultError("Set " + ", ".join(missing) + ", save, then test.")
    addr = _addr_for(None)
    resp = _authed("GET", addr, "auth/token/lookup-self", "Looking up the token")
    if resp.status_code >= 400:
        raise _fail(resp, "Looking up the token")
    data = (resp.json() or {}).get("data") or {}
    policies = [p for p in (data.get("policies") or []) if isinstance(p, str)]
    ttl = data.get("ttl")
    how = {AUTH_APPROLE: "AppRole", AUTH_JWT: "the dashboard's SPIFFE identity"}.get(
        auth_mode(), "the stored token")
    msg = f"Signed in to {LABEL} with {how}"
    if policies:
        msg += f"; policies: {', '.join(policies)}"
    if isinstance(ttl, int) and ttl > 0:
        msg += f"; the token expires in {ttl // 60} min"
    elif ttl == 0:
        msg += "; the token does not expire"
    msg += "."
    if "root" in policies:
        msg += " This is a root token: use one with a narrow policy instead."
    return {"ok": True, "message": msg, "policies": policies}
