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

**Read only in this slice.** The dashboard does not write to Vault yet, so Vault is not a
storage backend or a migration target (``api/secrets.py`` refuses both).

**Sign-in.** ``token`` uses a stored token. ``approle`` logs in with a role id and a
stored secret id, and caches the token it gets in this process until shortly before its
lease ends; a 403 drops the cached token and logs in once more. Both stored values are
read through config_service, so they may live in another backend, but never in Vault
itself (that would ask Vault for the key to Vault): such a reference is refused by name.

**The address** is set by an administrator. It must be HTTPS and not this machine, a
link-local address (cloud metadata) or an unroutable one. Private addresses are allowed,
because that is where a Vault cluster normally is. An optional CA certificate is added to
the bundle the dashboard already trusts (``http_ca``); verification is never turned off.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import ssl
import threading
import time
from datetime import datetime, timezone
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
AUTH_MODES = (AUTH_TOKEN, AUTH_APPROLE)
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
    return (addr, _cfg("vault_namespace"), auth_mode(), _cfg("vault_approle_mount"),
            _cfg("vault_approle_role_id"))


def _approle_login(addr: str) -> tuple:
    mount = (_cfg("vault_approle_mount") or "approle").strip("/")
    if not _MOUNT_RE.match(mount):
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
    auth = (resp.json() or {}).get("auth") or {}
    token = auth.get("client_token") or ""
    if not token:
        raise VaultError(f"{LABEL}: the AppRole sign-in returned no token.")
    lease = auth.get("lease_duration") or 0
    life = float(lease) if lease else 3600.0
    return token, time.monotonic() + max(5.0, life - _TOKEN_MARGIN_S)


def _token(addr: str, *, fresh: bool = False) -> str:
    if auth_mode() != AUTH_APPROLE:
        if auth_mode() != AUTH_TOKEN:
            raise VaultError(f"Unknown Vault sign-in method {auth_mode()!r}; use token "
                             "or approle.")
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
    token, expires = _approle_login(addr)
    with _lock:
        _tokens[key] = (token, expires)
    return token


def _authed(method: str, addr: str, path: str, what: str, body=None) -> httpx.Response:
    """One call with the dashboard's token; on AppRole a 403 signs in once more."""
    resp = _call(method, addr, path, _token(addr), body=body, what=what)
    if resp.status_code == 403 and auth_mode() == AUTH_APPROLE:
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


def _mount(addr: str, path: str) -> tuple:
    """``(mount, kv_version, rest)`` for a full path; refuses anything but a KV mount."""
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
    if not mount or not rest:
        raise VaultError(f"{LABEL}: {path} names a mount, not a secret in it.")
    return mount, version, rest


def _kv_read(addr: str, ref: str) -> tuple:
    path, field = parse_ref(ref)
    mount, version, rest = _mount(addr, path)
    api = (f"{_quote(mount)}/data/{_quote(rest)}" if version == "2"
           else f"{_quote(mount)}/{_quote(rest)}")
    resp = _authed("GET", addr, api, f"Reading {path}")
    if resp.status_code == 404:
        try:
            body = resp.json() or {}
        except ValueError:
            body = {}
        meta = ((body.get("data") or {}) if isinstance(body, dict) else {})
        meta = (meta.get("metadata") or {}) if isinstance(meta, dict) else {}
        if meta.get("deletion_time") or meta.get("destroyed"):
            raise VaultError(f"{LABEL}: the latest version of {path} has been deleted.")
        raise VaultError(f"{LABEL}: no secret at {path}.")
    if resp.status_code >= 400:
        raise _fail(resp, f"Reading {path}")
    data = (resp.json() or {}).get("data") or {}
    if version == "2":
        data = data.get("data") or {}
    if not isinstance(data, dict):
        raise VaultError(f"{LABEL}: {path} did not hold a key/value secret.")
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
    how = "AppRole" if auth_mode() == AUTH_APPROLE else "the stored token"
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
