"""Entra ID bearer tokens for outbound notification endpoints.

Why this exists: a Power Automate Workflows webhook whose trigger is set to "Any user in
my tenant" (the only choice some tenants allow; "Anyone" is greyed out) answers 401 to a
bare POST. It wants ``Authorization: Bearer <Entra token>``. A Slack URL or an "Anyone"
Flow carries its credential in the URL; this one carries it in a header, so the dashboard
has to fetch a token the way any other OAuth client does.

The grant is ``client_credentials`` against the tenant's own v2 endpoint, using an app
registration the operator creates. Nothing here is Teams-specific: any ``custom`` receiver
that validates Entra tokens can use it.

Design notes, each one a thing that would otherwise bite:

* **Process-local cache, on purpose.** The app runs ``gunicorn -w 2`` and the worker runs
  several replicas, so each process holds its own token. That is correct here -- a token is
  cheap to mint and carries no state -- and sharing one would need a store for no gain.
  The cache is keyed on a hash of the secret as well as the ids, so rotating the secret on
  an endpoint is picked up on the next send rather than after the old token expires.
* **The authority host is fixed.** Only the tenant segment is operator input, and it is
  validated, so a saved endpoint cannot turn the token request into a request to an
  arbitrary host carrying the client secret.
* **Failures name the AADSTS code.** ``invalid_client`` / ``AADSTS7000215`` (bad secret) and
  ``AADSTS7000222`` (expired secret) are the two operators will actually hit, and the
  description Entra returns says which. It is passed through; the secret never is.
"""
import hashlib
import logging
import re
import threading
import time
from typing import Optional

from . import http_ca

logger = logging.getLogger(__name__)

AUTH_MODES = ("none", "entra")

#: The audience Power Automate validates on a Workflows/HTTP-request trigger set to
#: "Any user in my tenant". Note the doubled slash: that is the resource identifier as
#: Microsoft publishes it, not a typo. Overridable per endpoint because it has changed
#: before and a receiver other than Power Automate will want its own.
DEFAULT_SCOPE = "https://service.flow.microsoft.com//.default"

_AUTHORITY = "https://login.microsoftonline.com/"
#: Tenant GUID or a verified domain. No slash, colon or whitespace: the value is spliced
#: into a URL path, so anything else is refused rather than escaped.
_TENANT_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-]{0,127}$")
_CLIENT_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-_]{0,127}$")

# Refresh this long before expiry so a token never dies mid-request.
_SKEW_SECONDS = 120

_lock = threading.Lock()
_cache: dict = {}


class TokenError(Exception):
    """A token could not be obtained. ``str(exc)`` is the diagnosis shown to the operator."""


def normalise_scope(scope: str) -> str:
    return (scope or "").strip() or DEFAULT_SCOPE


def validate(*, tenant_id: str, client_id: str, scope: str = "") -> Optional[str]:
    """Return a human-readable problem with the non-secret settings, or None.

    Shared by the API (a friendly 400 at save time) and :func:`get_token` (the guard at
    send time, for rows that predate a rule)."""
    if not _TENANT_RE.match((tenant_id or "").strip()):
        return ("The Entra tenant must be a tenant ID (GUID) or a domain such as "
                "contoso.onmicrosoft.com.")
    if not _CLIENT_RE.match((client_id or "").strip()):
        return "The Entra client (application) ID is missing or malformed."
    sc = normalise_scope(scope)
    if not sc.lower().startswith("https://") or not sc.endswith("/.default") \
            or any(c.isspace() for c in sc):
        return "The scope must be an https:// resource ending in /.default."
    return None


def _key(tenant_id: str, client_id: str, secret: str, scope: str) -> tuple:
    # A digest, never the secret itself, so a heap dump of the cache keys is not a leak.
    return (tenant_id, client_id, scope, hashlib.sha256(secret.encode("utf-8")).hexdigest())


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def _fetch(tenant_id: str, client_id: str, secret: str, scope: str) -> dict:
    """One blocking client-credentials request. Run it in a thread, never on the loop."""
    import msal                                       # imported late: only this path needs it

    app = msal.ConfidentialClientApplication(
        client_id=client_id,
        client_credential=secret,
        authority=_AUTHORITY + tenant_id,
        # Behind a TLS-inspecting proxy msal's own `requests` session would otherwise
        # fail CERTIFICATE_VERIFY_FAILED; see services/http_ca for the whole story.
        verify=http_ca.verify(),
        timeout=15,
    )
    return app.acquire_token_for_client(scopes=[scope])


def get_token(*, tenant_id: str, client_id: str, secret: str, scope: str = "") -> str:
    """A bearer token for the endpoint's receiver. Blocking; call via ``to_thread``.

    Raises :class:`TokenError` with Entra's own error text. Never logs the secret or the
    token.
    """
    tenant_id = (tenant_id or "").strip()
    client_id = (client_id or "").strip()
    secret = (secret or "").strip()
    scope = normalise_scope(scope)

    problem = validate(tenant_id=tenant_id, client_id=client_id, scope=scope)
    if problem:
        raise TokenError(problem)
    if not secret:
        raise TokenError("No Entra client secret is stored for this endpoint (or it could "
                         "not be decrypted -- has JWT_SECRET_KEY changed?).")

    key = _key(tenant_id, client_id, secret, scope)
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[1] - _SKEW_SECONDS > now:
            return hit[0]

    try:
        result = _fetch(tenant_id, client_id, secret, scope)
    except Exception as exc:                          # noqa: BLE001 - msal/requests surface many types
        raise TokenError(f"Could not reach Entra ID: {type(exc).__name__}: {exc}") from exc

    token = (result or {}).get("access_token")
    if not token:
        code = (result or {}).get("error") or "unknown_error"
        desc = ((result or {}).get("error_description") or "").strip().splitlines()
        # First line only: the rest is a trace id and a timestamp that help nobody here.
        raise TokenError(f"Entra refused the token request ({code}): "
                         f"{desc[0][:300] if desc else 'no description returned'}")

    ttl = int((result or {}).get("expires_in") or 3600)
    with _lock:
        # Bounded: endpoints are capped at 20, but a rotated secret leaves a dead key.
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = (token, now + ttl)
    return token
