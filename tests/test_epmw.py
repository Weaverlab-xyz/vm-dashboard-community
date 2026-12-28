"""EPM for Windows, slice 1: a registry tenant of kind ``epmw``, an OAuth client, and Verify.

Pins: the client authenticates with client credentials (never a PAT) against the instance
host; a Target never repr()s a credential and nothing here reads the install's settings; a
token is cached and a 401 refetches once; refusals name the remedy; Verify makes the same
read the later slices will; the kind is registry-only (not a POV product) until its POV
column exists; the POV pickers do not offer it.

Runs under pytest, or standalone:
    python tests/test_epmw.py
"""
import asyncio
import os
import sys
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-epmw")

INSTANCE = "https://acme-services.pm.beyondtrustcloud.com"


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _tenant(base=INSTANCE, client_id="cid", secret="SECRET_x", name="Acme"):
    return SimpleNamespace(name=name, kind="epmw", base_url=base, client_id=client_id,
                           secret=secret, api_base=base)


def _svc():
    from web_dashboard.services import epmw_service
    epmw_service._TOKENS.clear()
    return epmw_service


class _Mock:
    """Patch ``httpx.AsyncClient`` in epmw_service with a MockTransport."""
    def __init__(self, svc, handler):
        self.svc, self.handler = svc, handler

    def __enter__(self):
        import httpx
        self.orig = self.svc.httpx.AsyncClient
        handler = self.handler
        orig = self.orig
        self.svc.httpx.AsyncClient = lambda **kw: orig(
            **{**kw, "transport": httpx.MockTransport(handler)})
        return self

    def __exit__(self, *a):
        self.svc.httpx.AsyncClient = self.orig


def test_target_holds_the_credentials_but_never_shows_them():
    svc = _svc()
    t = svc.target_from_tenant(_tenant())
    assert t.base == INSTANCE and t.client_id == "cid" and t.client_secret == "SECRET_x"
    assert "SECRET_x" not in repr(t) and "cid" not in repr(t)


def test_a_pasted_path_is_trimmed_back_to_the_instance_host():
    svc = _svc()
    for pasted in (INSTANCE + "/", INSTANCE + "/management-api", INSTANCE + "/management-api/swagger",
                   "acme-services.pm.beyondtrustcloud.com"):
        assert svc.target_from_tenant(_tenant(base=pasted)).base == INSTANCE, pasted


def test_a_tenant_missing_a_field_is_refused_naming_it():
    svc = _svc()
    for bad, word in ((_tenant(base=""), "instance URL"), (_tenant(client_id=""), "client id"),
                      (_tenant(secret=""), "client secret")):
        try:
            svc.target_from_tenant(bad)
        except svc.EpmwError as exc:
            assert word in str(exc) and "Acme" in str(exc)
        else:
            raise AssertionError(f"expected a refusal for {word}")


def test_the_token_request_is_client_credentials_on_the_instance_host():
    import httpx
    svc = _svc()
    seen = {}

    def handler(req):
        if req.url.path == "/oauth/connect/token":
            seen["token_url"] = str(req.url)
            seen["body"] = req.content.decode()
            return httpx.Response(200, json={"access_token": "TOK1", "expires_in": 3600,
                                             "token_type": "Bearer"})
        seen["auth"] = req.headers.get("authorization")
        seen["api_url"] = str(req.url)
        return httpx.Response(200, json={"version": "26.1"})

    with _Mock(svc, handler):
        info = asyncio.run(svc.about(svc.target_from_tenant(_tenant())))
    assert seen["token_url"] == f"{INSTANCE}/oauth/connect/token"
    assert "grant_type=client_credentials" in seen["body"] and "client_id=cid" in seen["body"]
    assert seen["auth"] == "Bearer TOK1"
    assert seen["api_url"] == f"{INSTANCE}/management-api/v3/About"
    assert info == {"version": "26.1"}


def test_the_token_is_cached_and_a_401_refetches_exactly_once():
    import httpx
    svc = _svc()
    calls = {"token": 0, "api": 0}

    def handler(req):
        if req.url.path == "/oauth/connect/token":
            calls["token"] += 1
            return httpx.Response(200, json={"access_token": f"TOK{calls['token']}", "expires_in": 3600})
        calls["api"] += 1
        if req.headers.get("authorization") == "Bearer TOK1":
            return httpx.Response(401, json={"title": "expired"})
        return httpx.Response(200, json={})

    target = svc.target_from_tenant(_tenant())
    with _Mock(svc, handler):
        asyncio.run(svc.about(target))       # TOK1 rejected, TOK2 accepted
        assert calls == {"token": 2, "api": 2}
        asyncio.run(svc.about(target))       # TOK2 served from cache
        assert calls == {"token": 2, "api": 3}


def test_a_second_401_is_a_refusal_not_a_loop():
    import httpx
    svc = _svc()

    def handler(req):
        if req.url.path == "/oauth/connect/token":
            return httpx.Response(200, json={"access_token": "T", "expires_in": 3600})
        return httpx.Response(401)

    with _Mock(svc, handler):
        try:
            asyncio.run(svc.about(svc.target_from_tenant(_tenant())))
        except svc.EpmwError as exc:
            assert "rejected" in str(exc)
        else:
            raise AssertionError("expected a refusal")


def test_a_rotated_secret_does_not_reuse_the_old_secrets_token():
    svc = _svc()
    a = svc.target_from_tenant(_tenant(secret="one"))
    b = svc.target_from_tenant(_tenant(secret="two"))
    assert svc._cache_key(a) != svc._cache_key(b)
    assert "one" not in repr(svc._cache_key(a))


def test_refusals_name_the_remedy():
    import httpx
    svc = _svc()

    def bad_secret(req):
        return httpx.Response(400, json={"error": "invalid_client"})

    with _Mock(svc, bad_secret):
        try:
            asyncio.run(svc.get_token(svc.target_from_tenant(_tenant())))
        except svc.EpmwError as exc:
            assert "client id or secret" in str(exc) and "invalid_client" in str(exc)
            assert "SECRET_x" not in str(exc)
        else:
            raise AssertionError("expected a refusal")
    for code, needle in ((403, "permission group"), (423, "locked"), (429, "rate limit")):
        resp = httpx.Response(code, json={})
        try:
            svc._raise_for_api_error(resp, "do a thing")
        except svc.EpmwError as exc:
            assert needle in str(exc), (code, str(exc))
        else:
            raise AssertionError(code)


def test_verify_reports_a_result_not_an_exception():
    import httpx
    from web_dashboard.services import bt_tenant_verify as v
    svc = _svc()

    def ok(req):
        if req.url.path == "/oauth/connect/token":
            return httpx.Response(200, json={"access_token": "T", "expires_in": 3600})
        return httpx.Response(200, json={"version": "26.1"})

    with _Mock(svc, ok):
        good, msg = asyncio.run(v._verify_epmw(_tenant()))
    assert good and "26.1" in msg

    good, msg = asyncio.run(v._verify_epmw(_tenant(client_id="")))
    assert not good and "client id" in msg

    def boom(req):
        raise httpx.ConnectTimeout("nope")

    with _Mock(svc, boom):
        good, msg = asyncio.run(v._verify_epmw(_tenant()))
    assert not good and "did not answer in time" in msg


def test_the_kind_is_registered_verifiable_and_a_pov_product():
    from web_dashboard.services import bt_tenant_service as s, bt_tenant_verify as v
    assert "epmw" in s.VALID_KINDS and "epmw" in s.VERIFIABLE_KINDS and "epmw" in v._VERIFIERS
    assert s.OPTION_KEYS["epmw"] == ("tenant_id", "installation_id", "group_id", "service_uri",
                                         "policy_id", "assignable_groups")
    assert s.REQUIRED_OPTIONS["epmw"] == ()
    assert s.default_base_url("epmw") == ""
    # Slice 2: a POV holds one, so the pickers offer it.
    assert s.TENANT_COLUMNS["epmw"] == "epmw_tenant_id"


def test_a_registered_epmw_tenant_never_makes_a_pov_build_ask_for_one():
    """``missing_for_build`` once walked every kind and indexed TENANT_COLUMNS, so a
    kind without a POV column turned every blueprint build into a 500. It walks the
    columns now, and an EPM-W tenant is asked for only when the build tests the product."""
    from web_dashboard.services import bt_tenant_service as s
    src = _read("web_dashboard", "services", "bt_tenant_service.py")
    assert "tuple(TENANT_COLUMNS)" in src
    assert set(s.TENANT_COLUMNS) <= set(s.VALID_KINDS)
    assert s.missing_for_build(None, ("pra",), {"pra_tenant_id": "x"}) == []


def test_the_install_seeds_no_epmw_tenant_from_its_own_settings():
    from web_dashboard.services import bt_tenant_service as s
    assert s._SINGLETON_SPEC["epmw"] == {"base_url": "", "client_id": "", "secret": "", "options": {}}


def test_the_module_reads_no_install_setting_and_has_no_write_verb():
    src = _read("web_dashboard", "services", "epmw_service.py")
    # No import of the config layer, so there is nothing to fall back to.
    assert "import config_service" not in src and "from ..config" not in src
    assert "config_service." not in src and "getattr(settings" not in src
    assert "client.post" in src and "client.put" not in src and "client.patch" not in src \
        and "client.delete" not in src                          # the token request only
    # Slice 4 added exactly two writes; no delete, and nothing else that creates or updates.
    assert not [n for n in dir(_svc()) if n.startswith(("create", "update", "delete"))]
    assert [n for n in dir(_svc()) if n.startswith(("add_", "assign"))] == \
        ["add_application", "assign_revision"]


def test_the_kinds_endpoint_marks_what_a_pov_can_hold():
    src = _read("web_dashboard", "api", "bt_tenants.py")
    assert '"pov_product": k in bt_tenant_service.TENANT_COLUMNS' in src


def test_the_pov_pickers_iterate_pov_kinds_and_the_register_form_all_kinds():
    html = _read("web_dashboard", "templates", "pov", "index.html")
    js = _read("web_dashboard", "static", "js", "pov_index.js")
    assert "get povKinds()" in js and "pov_product !== false" in js
    for key in ("'quick-scope-'", "'scope-'", "'pick-'"):
        assert f'x-for="k in povKinds" :key="{key}' in html, key
    assert 'x-for="k in tenantKinds" :key="\'new-\' + k.kind"' in html


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL", name, "-", repr(exc))
    sys.exit(1 if failed else 0)
