"""OAuth2 client-credentials bearer tokens for outbound notification endpoints.

Two modes. ``entra`` is the original and the common case (below). ``oauth2`` is the same
grant against any token URL the operator names -- Okta, Auth0, Keycloak, an internal
gateway -- for a receiver that is not Entra-protected. Everything after the token is
fetched (cache, header, error handling) is shared.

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
* **``entra``: the authority host is fixed.** Only the tenant segment is operator input,
  and it is validated, so a saved endpoint cannot turn the token request into a request to
  an arbitrary host carrying the client secret.
* **``oauth2``: the host is operator input, so it gets the webhook guard.** The token URL
  runs through ``outbound_url.check_webhook_url`` -- no loopback, link-local or cloud
  metadata, private ranges only if the operator has allowed private webhook targets -- at
  save time and again at every fetch (a name can resolve somewhere else later), and
  redirects are not followed, because a redirect would carry the secret to a new host.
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

AUTH_MODES = ("none", "entra", "oauth2")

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


def validate(*, tenant_id: str = "", client_id: str, scope: str = "",
             mode: str = "entra", token_url: str = "", audience: str = "") -> Optional[str]:
    """Return a human-readable problem with the non-secret settings, or None.

    Shared by the API (a friendly 400 at save time) and :func:`get_token` (the guard at
    send time, for rows that predate a rule)."""
    if mode == "oauth2":
        return _validate_oauth2(client_id=client_id, scope=scope, token_url=token_url,
                                audience=audience)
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


def _validate_oauth2(*, client_id: str, scope: str, token_url: str,
                     audience: str) -> Optional[str]:
    url = (token_url or "").strip()
    if not url.lower().startswith("https://"):
        return "The token URL must start with https:// (a client secret is sent to it)."
    if any(c.isspace() for c in url):
        return "The token URL must not contain spaces."
    cid = (client_id or "").strip()
    if not cid or len(cid) > 256 or any(c.isspace() for c in cid):
        return "The client ID is missing or malformed."
    if len((scope or "").strip()) > 255 or len((audience or "").strip()) > 255:
        return "The scope and audience must be at most 255 characters."
    return None


def check_token_url(token_url: str) -> Optional[str]:
    """Where the token URL points, not only how it is spelled. Returns a problem or None.

    The same guard the webhook URL itself gets; imported late because it pulls in the
    policy module, which the pure validators above must not need."""
    from . import notify_policy, outbound_url
    try:
        outbound_url.check_webhook_url(token_url,
                                       allow_private=notify_policy.allow_private_targets())
    except outbound_url.OutboundURLRefused as exc:
        return f"Token URL refused: {exc}"
    return None


def _key(mode: str, tenant_id: str, client_id: str, secret: str, scope: str,
         token_url: str, audience: str) -> tuple:
    # A digest, never the secret itself, so a heap dump of the cache keys is not a leak.
    return (mode, tenant_id, client_id, scope, token_url, audience,
            hashlib.sha256(secret.encode("utf-8")).hexdigest())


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


def _fetch_oauth2(token_url: str, client_id: str, secret: str, scope: str,
                  audience: str) -> dict:
    """One blocking client-credentials request to an operator-named token URL.

    Credentials go in the form body (``client_secret_post``), which Okta, Auth0 and
    Keycloak all accept. Returns the parsed JSON, or an ``{"error": …}`` dict shaped like
    msal's so :func:`get_token` treats both modes the same way."""
    import httpx

    problem = check_token_url(token_url)
    if problem:
        return {"error": "token_url_refused", "error_description": problem}
    form = {"grant_type": "client_credentials", "client_id": client_id,
            "client_secret": secret}
    if scope:
        form["scope"] = scope
    if audience:
        form["audience"] = audience
    resp = httpx.post(token_url, data=form, timeout=15.0, verify=http_ca.verify(),
                      trust_env=True, follow_redirects=False,
                      headers={"Accept": "application/json"})
    try:
        body = resp.json()
    except ValueError:                                # not JSON at all (JSONDecodeError)
        body = {}
    if resp.status_code == 200 and isinstance(body, dict) and body.get("access_token"):
        return body
    if resp.status_code in (301, 302, 303, 307, 308):
        return {"error": "redirected",
                "error_description": "the token URL redirected; use its final address"}
    err = body.get("error") if isinstance(body, dict) else None
    desc = body.get("error_description") if isinstance(body, dict) else None
    return {"error": err or f"http_{resp.status_code}",
            "error_description": desc or f"HTTP {resp.status_code} from the token URL"}


def get_token(*, tenant_id: str = "", client_id: str, secret: str, scope: str = "",
              mode: str = "entra", token_url: str = "", audience: str = "") -> str:
    """A bearer token for the endpoint's receiver. Blocking; call via ``to_thread``.

    Raises :class:`TokenError` with Entra's own error text. Never logs the secret or the
    token.
    """
    tenant_id = (tenant_id or "").strip()
    client_id = (client_id or "").strip()
    secret = (secret or "").strip()
    token_url = (token_url or "").strip()
    audience = (audience or "").strip()
    # Entra needs a scope and has a default; a generic server often wants none at all.
    scope = normalise_scope(scope) if mode != "oauth2" else (scope or "").strip()

    problem = validate(tenant_id=tenant_id, client_id=client_id, scope=scope, mode=mode,
                       token_url=token_url, audience=audience)
    if problem:
        raise TokenError(problem)
    if not secret:
        raise TokenError("No Entra client secret is stored for this endpoint (or it could "
                         "not be decrypted -- has JWT_SECRET_KEY changed?).")

    key = _key(mode, tenant_id, client_id, secret, scope, token_url, audience)
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[1] - _SKEW_SECONDS > now:
            return hit[0]

    target = "the token URL" if mode == "oauth2" else "Entra ID"
    try:
        if mode == "oauth2":
            result = _fetch_oauth2(token_url, client_id, secret, scope, audience)
        else:
            result = _fetch(tenant_id, client_id, secret, scope)
    except Exception as exc:                          # noqa: BLE001 - msal/httpx surface many types
        raise TokenError(f"Could not reach {target}: {type(exc).__name__}: {exc}") from exc

    token = (result or {}).get("access_token")
    if not token:
        code = (result or {}).get("error") or "unknown_error"
        desc = ((result or {}).get("error_description") or "").strip().splitlines()
        # First line only: the rest is a trace id and a timestamp that help nobody here.
        raise TokenError(f"{'The token server' if mode == 'oauth2' else 'Entra'} refused the "
                         f"token request ({code}): "
                         f"{desc[0][:300] if desc else 'no description returned'}")

    ttl = int((result or {}).get("expires_in") or 3600)
    with _lock:
        # Bounded: endpoints are capped at 20, but a rotated secret leaves a dead key.
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = (token, now + ttl)
    return token
