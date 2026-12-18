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
