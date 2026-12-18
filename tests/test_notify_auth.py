"""Unit tests for services/notify_auth.py -- Entra bearer tokens for webhook endpoints.

What these pin, each of which fails silently or confusingly in production:

  * the token is minted with the tenant's own authority and the configured scope;
  * a token is cached, and a ROTATED secret is not served the old token;
  * Entra's error code and first description line reach the operator, the secret never;
  * the tenant segment cannot smuggle a path or host into the token URL;
  * the Authorization header reaches the POST for any format, and only when set.

No network and no msal: the module's `_fetch` is replaced. Runs under pytest, or
standalone:  python tests/test_notify_auth.py
"""
import asyncio
import importlib.util
import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load():
    pkg = sys.modules.setdefault("web_dashboard", types.ModuleType("web_dashboard"))
    pkg.__path__ = []
    services = types.ModuleType("web_dashboard.services")
    services.__path__ = []
    sys.modules["web_dashboard.services"] = services
    for name in ("http_ca", "notify_auth"):
        path = os.path.join(_ROOT, "web_dashboard", "services", f"{name}.py")
        spec = importlib.util.spec_from_file_location(f"web_dashboard.services.{name}", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[f"web_dashboard.services.{name}"] = mod
        setattr(services, name, mod)
        spec.loader.exec_module(mod)
    return services.notify_auth


na = _load()
_REAL_FETCH_OAUTH2 = na._fetch_oauth2

T = "11111111-2222-3333-4444-555555555555"
C = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _fetcher(result, calls):
    def fake(tenant_id, client_id, secret, scope):
        calls.append((tenant_id, client_id, secret, scope))
        return result() if callable(result) else result
    return fake


def _reset(fetch):
    na.clear_cache()
    na._fetch = fetch


def test_a_token_is_minted_for_the_default_scope_and_cached():
    calls = []
    _reset(_fetcher({"access_token": "tok-1", "expires_in": 3600}, calls))
    a = na.get_token(tenant_id=T, client_id=C, secret="s3cret")
    b = na.get_token(tenant_id=T, client_id=C, secret="s3cret")
    assert a == b == "tok-1"
    assert len(calls) == 1, "the second send must reuse the cached token"
    assert calls[0][3] == na.DEFAULT_SCOPE


def test_a_rotated_secret_is_not_served_the_old_token():
    calls = []
    tokens = iter(["old", "new"])
    _reset(_fetcher(lambda: {"access_token": next(tokens), "expires_in": 3600}, calls))
    assert na.get_token(tenant_id=T, client_id=C, secret="one") == "old"
    assert na.get_token(tenant_id=T, client_id=C, secret="two") == "new"


def test_a_token_about_to_expire_is_refreshed():
    calls = []
    tokens = iter(["short", "fresh"])
    _reset(_fetcher(lambda: {"access_token": next(tokens), "expires_in": 30}, calls))
    assert na.get_token(tenant_id=T, client_id=C, secret="s") == "short"
    # 30s lifetime is inside the refresh skew, so the next call must mint again.
    assert na.get_token(tenant_id=T, client_id=C, secret="s") == "fresh"


def test_entra_errors_name_the_code_and_never_the_secret():
    _reset(_fetcher({"error": "invalid_client",
                     "error_description": "AADSTS7000222: The provided client secret keys "
                                          "are expired.\r\nTrace ID: x\r\nTimestamp: y"}, []))
    try:
        na.get_token(tenant_id=T, client_id=C, secret="hunter2-secret")
    except na.TokenError as exc:
        text = str(exc)
        assert "invalid_client" in text and "AADSTS7000222" in text
        assert "Trace ID" not in text, "only the first description line is shown"
        assert "hunter2-secret" not in text
    else:
        raise AssertionError("expected TokenError")


def test_a_transport_failure_is_a_token_error():
    def boom(*a):
        raise ConnectionError("proxy said no")
    na.clear_cache()
    na._fetch = boom
    try:
        na.get_token(tenant_id=T, client_id=C, secret="s")
    except na.TokenError as exc:
        assert "ConnectionError" in str(exc)
    else:
        raise AssertionError("expected TokenError")


def test_a_missing_secret_is_refused_before_any_request():
    calls = []
    _reset(_fetcher({"access_token": "x"}, calls))
    try:
        na.get_token(tenant_id=T, client_id=C, secret="")
    except na.TokenError:
        pass
    else:
        raise AssertionError("expected TokenError")
    assert calls == []


def test_the_tenant_cannot_smuggle_a_path_or_host():
    for bad in ("evil.example/", "a/../b", "t@evil", "t:443", "t e", "", "-x"):
        assert na.validate(tenant_id=bad, client_id=C), bad
    assert na.validate(tenant_id=T, client_id=C) is None
    assert na.validate(tenant_id="contoso.onmicrosoft.com", client_id=C) is None


def test_the_scope_must_be_an_https_default_resource():
    assert na.validate(tenant_id=T, client_id=C, scope="http://x/.default")
    assert na.validate(tenant_id=T, client_id=C, scope="https://x/no-default")
    assert na.validate(tenant_id=T, client_id=C, scope="https://x/.default") is None
    assert na.validate(tenant_id=T, client_id=C, scope="") is None  # blank = default


def test_the_default_scope_keeps_its_doubled_slash():
    # Microsoft publishes the Power Automate resource id with `//`; "fixing" it breaks auth.
    assert na.DEFAULT_SCOPE == "https://service.flow.microsoft.com//.default"


# ── generic oauth2 ───────────────────────────────────────────────────────────

URL = "https://idp.example.com/oauth2/token"


def _oauth2(result, calls):
    def fake(token_url, client_id, secret, scope, audience):
        calls.append((token_url, client_id, secret, scope, audience))
        return result() if callable(result) else result
    na.clear_cache()
    na._fetch_oauth2 = fake


def test_oauth2_posts_to_the_given_url_and_sends_no_scope_when_blank():
    calls = []
    _oauth2({"access_token": "o-1", "expires_in": 600}, calls)
    tok = na.get_token(mode="oauth2", client_id="cid", secret="s", token_url=URL)
    assert tok == "o-1"
    assert calls == [(URL, "cid", "s", "", "")], calls   # no Entra default scope leaks in


def test_oauth2_passes_scope_and_audience_through():
    calls = []
    _oauth2({"access_token": "o-2"}, calls)
    na.get_token(mode="oauth2", client_id="cid", secret="s", token_url=URL,
                 scope="alerts:write", audience="https://api.example.com")
    assert calls[0][3:] == ("alerts:write", "https://api.example.com")


def test_oauth2_tokens_are_cached_per_url_so_two_servers_never_share_one():
    calls = []
    toks = iter(["a", "b"])
    _oauth2(lambda: {"access_token": next(toks), "expires_in": 3600}, calls)
    a = na.get_token(mode="oauth2", client_id="c", secret="s", token_url=URL)
    b = na.get_token(mode="oauth2", client_id="c", secret="s",
                     token_url="https://other.example.com/token")
    assert (a, b) == ("a", "b")
    assert na.get_token(mode="oauth2", client_id="c", secret="s", token_url=URL) == "a"
    assert len(calls) == 2


def test_an_entra_token_is_never_served_to_an_oauth2_endpoint():
    na.clear_cache()
    na._fetch = _fetcher({"access_token": "entra-tok", "expires_in": 3600}, [])
    na.get_token(tenant_id=T, client_id="c", secret="s")
    calls = []
    na._fetch_oauth2 = lambda *a: (calls.append(a) or {"access_token": "oauth-tok"})
    assert na.get_token(mode="oauth2", client_id="c", secret="s", token_url=URL) == "oauth-tok"


def test_oauth2_errors_name_the_server_not_entra():
    _oauth2({"error": "invalid_client", "error_description": "bad creds"}, [])
    try:
        na.get_token(mode="oauth2", client_id="c", secret="topsecret", token_url=URL)
    except na.TokenError as exc:
        assert "token server" in str(exc).lower() and "Entra" not in str(exc)
        assert "invalid_client" in str(exc) and "topsecret" not in str(exc)
    else:
        raise AssertionError("expected TokenError")


def test_oauth2_validation():
    v = lambda **k: na.validate(mode="oauth2", client_id=k.pop("client_id", "c"), **k)
    assert v(token_url=URL) is None
    assert v(token_url="http://idp.example.com/t"), "a secret must not go over plain http"
    assert v(token_url="idp.example.com/t")
    assert v(token_url="https://a b/t")
    assert v(token_url=URL, client_id="")
    assert v(token_url=URL, client_id="has space")
    # No tenant is required in this mode, and the Entra regexes do not apply.
    assert na.validate(mode="oauth2", client_id="app@corp:1", token_url=URL) is None


class _R:
    def __init__(self, status, body):
        self.status_code, self._b = status, body
    def json(self):
        if self._b is None:
            raise ValueError("not json")
        return self._b


_REAL_GUARD = na.check_token_url


def _with_httpx_double(post, guard, call):
    """Run `call` with sys.modules['httpx'] and the URL guard swapped, then put both back:
    leaving a stub httpx behind would break every test file collected after this one."""
    saved = sys.modules.get("httpx")
    double = types.ModuleType("httpx")
    double.post = post
    sys.modules["httpx"] = double
    na.check_token_url = guard
    try:
        return call()
    finally:
        na.check_token_url = _REAL_GUARD
        if saved is None:
            sys.modules.pop("httpx", None)
        else:
            sys.modules["httpx"] = saved


def _drive_real_fetch(resp, guard=None):
    """Run the REAL _fetch_oauth2 against a recording httpx double."""
    seen = {}
    def post(url, **kw):
        seen.update(url=url, **kw)
        return resp
    out = _with_httpx_double(post, guard or (lambda u: None),
                             lambda: _REAL_FETCH_OAUTH2(URL, "cid", "the-secret", "sc", "aud"))
    return out, seen


def test_the_real_oauth2_fetch_sends_a_form_body_and_never_follows_redirects():
    out, seen = _drive_real_fetch(_R(200, {"access_token": "t", "expires_in": 60}))
    assert out["access_token"] == "t"
    assert seen["url"] == URL and seen["follow_redirects"] is False
    assert seen["data"] == {"grant_type": "client_credentials", "client_id": "cid",
                            "client_secret": "the-secret", "scope": "sc", "audience": "aud"}


def test_the_real_oauth2_fetch_omits_blank_scope_and_audience():
    seen = {}
    _with_httpx_double(lambda url, **kw: (seen.update(**kw) or _R(200, {"access_token": "t"})),
                       lambda u: None, lambda: _REAL_FETCH_OAUTH2(URL, "cid", "s", "", ""))
    assert set(seen["data"]) == {"grant_type", "client_id", "client_secret"}, seen["data"]


def test_the_real_oauth2_fetch_refuses_before_sending_when_the_guard_says_no():
    out, seen = _drive_real_fetch(_R(200, {"access_token": "t"}),
                                  guard=lambda u: "Token URL refused: loopback")
    assert out["error"] == "token_url_refused" and "url" not in seen, "nothing was posted"


def test_the_real_oauth2_fetch_reports_a_redirect_instead_of_following_it():
    out, _seen = _drive_real_fetch(_R(302, None))
    assert out["error"] == "redirected"


def test_the_real_oauth2_fetch_surfaces_a_non_json_error_by_status():
    out, _seen = _drive_real_fetch(_R(503, None))
    assert out["error"] == "http_503" and "503" in out["error_description"]


# ── the header reaches the wire ──────────────────────────────────────────────

def _load_transports():
    import test_notify_transports as t           # reuses its stubbed package + httpx double
    return t


def test_the_bearer_header_is_sent_for_any_format_and_only_when_set():
    sys.path.insert(0, os.path.join(_ROOT, "tests"))
    t = _load_transports()
    nt = t.nt
    for fmt in ("teams", "slack", "custom"):
        t._fake_httpx(t._Resp(202, "ok"))
        asyncio.run(nt.post("https://prod-1.logic.azure.com/x", fmt, {"a": 1},
                            event_type="e", delivery_id="d", bearer="TOKEN"))
        assert t._FakeClient.last["headers"]["Authorization"] == "Bearer TOKEN", fmt
        t._fake_httpx(t._Resp(202, "ok"))
        asyncio.run(nt.post("https://prod-1.logic.azure.com/x", fmt, {"a": 1},
                            event_type="e", delivery_id="d"))
        assert "Authorization" not in t._FakeClient.last["headers"], fmt


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print("ok  ", fn.__name__)
        except Exception as exc:                  # noqa: BLE001
            failures += 1
            print("FAIL", fn.__name__, "-", repr(exc))
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
