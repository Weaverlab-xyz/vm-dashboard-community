"""Keycloak as a cloud identity provider (services/directory_idp/keycloak).

The mock below is shaped on what a real Keycloak 26.8.3 answered during development
(token, list and error bodies), but these run against httpx.MockTransport only. What
they pin:

- sign-in is client credentials at ``{base}/realms/{realm}/protocol/openid-connect/token``
  and every Admin API call goes under ``{base}/admin/realms/{realm}``, the realm kept as
  typed (realm names are case-sensitive);
- the server URL must be HTTPS and not a loopback, link-local, metadata or reserved
  address, with no credentials, query or fragment;
- paging is by offset: the browser's cursor is digits only, so it cannot carry a URL;
- search strips Keycloak's own search syntax, and a group search is flattened to the
  matching groups, named by path;
- a 403 names the realm-management role, and a 401 after a good sign-in names the
  kc-admin-api client scope that Keycloak 26.8 requires;
- ids are checked before they reach a path;
- writes are refused everywhere: the module, editability, registration and the toggle;
- registration validates the URL and realm, refuses a duplicate realm on the same
  server, allows the same realm name on another server, and stores no secret.

Run: python tests/test_directory_idp_keycloak.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile
from urllib.parse import parse_qs

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="idp-kc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-idp-keycloak-tests")

import httpx  # noqa: E402

from web_dashboard.database import Base, ManagedDirectory, SessionLocal, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import directory_service as ds  # noqa: E402
from web_dashboard.services.directory_idp import base  # noqa: E402
from web_dashboard.services.directory_idp import keycloak as kc  # noqa: E402
from web_dashboard.services.directory_idp.base import IdPConnection, IdPError  # noqa: E402

Base.metadata.create_all(bind=engine)

URL = "https://sso.example.com"
REALM = "LabRealm"
API = f"/admin/realms/{REALM}"
ENG = "89d7e243-a434-4583-9f5b-1e775e7c7c2e"
PLAT = "9e417083-7d6c-420d-bd6c-065f4a232440"
ANN = "be27a745-7dc9-4f49-b49a-0c24d57f36d1"
REF = "bt_safe://Dashboard/keycloak-secret"

_USERS = [{"id": f"u{i}", "username": n, "firstName": f, "lastName": l,
           "email": f"{n}@lab.example", "enabled": e}
          for i, (n, f, l, e) in enumerate([("anders", "Anders", "Holm", True),
                                            ("ann", "Ann", "Lee", True),
                                            ("bob", "Bob", "Ek", False),
                                            ("filler1", "", "", True)])]


def _run(coro):
    return asyncio.run(coro)


class _Keycloak:
    """One realm, answering the way Keycloak 26.8.3 did."""

    def __init__(self, admin_status=200):
        self.calls = []
        self.admin_status = admin_status

    def __call__(self, req):
        self.calls.append(req)
        path, p = req.url.path, req.url.params
        if path == f"/realms/{REALM}/protocol/openid-connect/token":
            form = parse_qs(req.content.decode())
            if form.get("client_secret") != ["good"]:
                return httpx.Response(401, json={"error": "unauthorized_client",
                                                 "error_description": "Invalid client or "
                                                 "Invalid client credentials"})
            return httpx.Response(200, json={"access_token": "KAT", "expires_in": 300,
                                             "token_type": "Bearer"})
        if path.startswith("/realms/"):
            return httpx.Response(404, json={"error": "Realm does not exist"})
        if not path.startswith(API):
            return httpx.Response(599, json={"error": f"unrouted {req.url}"})
        if self.admin_status != 200:
            return httpx.Response(self.admin_status,
                                  json={"error": f"HTTP {self.admin_status} Unauthorized"})
        rest = path[len(API):]
        first, size = int(p.get("first", "0")), int(p.get("max", "100"))
        if rest == "/users":
            rows = _USERS
            if p.get("search"):
                rows = [u for u in rows if u["username"].startswith(p["search"])]
            return httpx.Response(200, json=rows[first:first + size])
        if rest == "/groups":
            if p.get("search"):
                # Keycloak answers with ancestors, the match nested inside.
                return httpx.Response(200, json=[{
                    "id": ENG, "name": "Engineering", "path": "/Engineering",
                    "subGroupCount": 1, "subGroups": [{
                        "id": PLAT, "name": "Platform", "path": "/Engineering/Platform",
                        "subGroupCount": 0, "subGroups": []}]}])
            return httpx.Response(200, json=[
                {"id": ENG, "name": "Engineering", "path": "/Engineering", "subGroupCount": 1},
                {"id": "lab", "name": "Lab Admins", "path": "/Lab Admins", "subGroupCount": 0},
            ][first:first + size])
        if rest == f"/groups/{PLAT}":
            return httpx.Response(200, json={"id": PLAT, "name": "Platform",
                                             "path": "/Engineering/Platform"})
        if rest == f"/groups/{PLAT}/members":
            return httpx.Response(200, json=_USERS[:2][first:first + size])
        if rest == f"/users/{ANN}/groups":
            return httpx.Response(200, json=[
                {"id": ENG, "name": "Engineering", "path": "/Engineering"},
                {"id": PLAT, "name": "Platform", "path": "/Engineering/Platform"}])
        return httpx.Response(404, json={"error": "Could not find group by id"})


def _install(handler):
    base.transport = httpx.MockTransport(handler)
    return handler


def _uninstall():
    base.transport = None


def _conn(**kw):
    args = dict(directory_id="d1", provider="keycloak", endpoint=URL, tenant_id=REALM,
                client_id="dashboard", auth_mode="client_secret", secret="good",
                page_size=2)
    args.update(kw)
    return IdPConnection(**args)


def _refuses(fn, needle, exc=IdPError):
    try:
        fn()
    except exc as e:
        assert needle in str(e), str(e)
        return str(e)
    raise AssertionError(f"accepted; expected a refusal mentioning {needle!r}")


# ── endpoint and realm ────────────────────────────────────────────────────────

def test_server_url_must_be_https_and_not_this_machine():
    ok = {"sso.example.com": URL, "https://sso.example.com/": URL,
          "https://SSO.example.com:8443": "https://sso.example.com:8443",
          "https://sso.example.com/auth": "https://sso.example.com/auth",
          "https://10.0.0.5": "https://10.0.0.5"}
    for given, want in ok.items():
        assert kc.normalize_endpoint(given) == want, given
    for bad in ("http://sso.example.com", "https://localhost", "https://a.localhost",
                "https://127.0.0.1:8443", "https://169.254.169.254", "https://[::1]",
                "https://0.0.0.0", "https://240.0.0.1", "https://u:p@sso.example.com",
                "https://sso.example.com/?x=1", "https://sso.example.com/#f",
                "https://sso.example.com/a b", "https://sso.example.com:99999", ""):
        assert kc.normalize_endpoint(bad) == "", bad
    assert kc.valid_realm("LabRealm") and kc.valid_realm("lab.realm-1_x")
    for bad in ("", "../master", "lab realm", "a/b", "-x"):
        assert not kc.valid_realm(bad), bad


# ── sign-in and reads ─────────────────────────────────────────────────────────

def test_sign_in_and_reads_use_the_realm_as_typed():
    k = _install(_Keycloak())
    try:
        header, expires = _run(kc.auth_header(_conn()))
        assert header == "Bearer KAT" and expires > 0
        tok = k.calls[0]
        assert str(tok.url) == f"{URL}/realms/{REALM}/protocol/openid-connect/token"
        assert parse_qs(tok.content.decode()) == {"grant_type": ["client_credentials"],
                                                 "client_id": ["dashboard"],
                                                 "client_secret": ["good"]}
        info = _run(kc.test(_conn(), header))
        assert info["ok"] and REALM in info["detail"]
        assert all(c.url.path.startswith(API) for c in k.calls[1:])
        assert k.calls[-1].headers["Authorization"] == "Bearer KAT"
    finally:
        _uninstall()


def test_users_page_by_offset_and_search_by_prefix():
    k = _install(_Keycloak())
    try:
        c = _conn()
        p1 = _run(kc.list_users(c, "Bearer t"))
        assert [u["login"] for u in p1["items"]] == ["anders", "ann"] and p1["next"] == "2"
        assert (k.calls[-1].url.params["first"], k.calls[-1].url.params["max"]) == ("0", "2")
        p2 = _run(kc.list_users(c, "Bearer t", cursor=p1["next"]))
        assert [u["login"] for u in p2["items"]] == ["bob", "filler1"]
        assert p2["items"][0]["enabled"] is False and p2["items"][1]["display_name"] == "filler1"
        p3 = _run(kc.list_users(c, "Bearer t", cursor=p2["next"]))
        assert p3 == {"items": [], "next": ""}
        s = _run(kc.list_users(c, "Bearer t", q=' "an*" '))
        assert k.calls[-1].url.params["search"] == "an"
        assert [u["display_name"] for u in s["items"]] == ["Anders Holm", "Ann Lee"]
        before = len(k.calls)
        for bad in ("https://evil.example/x", "-1", "2&max=999", "1e9"):
            _refuses(lambda: _run(kc.list_users(c, "Bearer t", cursor=bad)), "cursor")
        assert len(k.calls) == before
    finally:
        _uninstall()


def test_groups_are_named_by_path_and_searches_flatten():
    k = _install(_Keycloak())
    try:
        c = _conn(page_size=50)
        out = _run(kc.list_groups(c, "Bearer t"))
        assert [g["name"] for g in out["items"]] == ["/Engineering", "/Lab Admins"]
        out = _run(kc.list_groups(c, "Bearer t", q="plat"))
        assert [(g["id"], g["name"]) for g in out["items"]] == [(PLAT, "/Engineering/Platform")]
        out = _run(kc.list_groups(c, "Bearer t", q="Eng"))
        assert [g["name"] for g in out["items"]] == ["/Engineering"]
        g = _run(kc.get_group(c, "Bearer t", PLAT))
        assert g["name"] == "/Engineering/Platform" and g["editable"] is False
        m = _run(kc.group_members(c, "Bearer t", PLAT))
        assert k.calls[-1].url.path == f"{API}/groups/{PLAT}/members"
        assert [u["login"] for u in m["items"]] == ["anders", "ann"] and m["next"] == ""
        mine = _run(kc.user_groups(c, "Bearer t", ANN))
        assert [x["name"] for x in mine["items"]] == ["/Engineering", "/Engineering/Platform"]
        _refuses(lambda: _run(kc.get_group(c, "Bearer t", "00000000-0000-0000-0000-000000000000")),
                 "HTTP 404")
        before = len(k.calls)
        for call in (lambda: kc.get_group(c, "Bearer t", "../users"),
                     lambda: kc.group_members(c, "Bearer t", "a b"),
                     lambda: kc.user_groups(c, "Bearer t", "x/../y")):
            _refuses(lambda: _run(call()), "not a Keycloak")
        assert len(k.calls) == before
    finally:
        _uninstall()


def test_refusals_name_the_fix():
    _install(_Keycloak())
    try:
        _refuses(lambda: _run(kc.auth_header(_conn(secret="nope"))), "Invalid client")
        _refuses(lambda: _run(kc.auth_header(_conn(tenant_id="labrealm"))), "Realm does not exist")
        _refuses(lambda: _run(kc.auth_header(_conn(auth_mode="ssws"))), "unsupported")
        _refuses(lambda: _run(kc.auth_header(_conn(endpoint="https://127.0.0.1"))),
                 "not a usable HTTPS")
        _refuses(lambda: _run(kc.auth_header(_conn(tenant_id="a/b"))), "not a realm name")
        _install(_Keycloak(admin_status=403))
        for fn in (lambda: kc.test(_conn(), "Bearer t"),
                   lambda: kc.list_users(_conn(), "Bearer t"),
                   lambda: kc.get_group(_conn(), "Bearer t", PLAT),
                   lambda: kc.user_groups(_conn(), "Bearer t", ANN)):
            _refuses(lambda: _run(fn()), "realm-management role view-users")
        _install(_Keycloak(admin_status=401))
        msg = _refuses(lambda: _run(kc.test(_conn(), "Bearer t")), kc.ADMIN_API_SCOPE)
        assert "Default scope" in msg and "(HTTP 401)" in msg      # still triggers re-sign-in
        _install(_Keycloak(admin_status=500))
        msg = _refuses(lambda: _run(kc.list_groups(_conn(), "Bearer t")), "HTTP 500")
        assert "view-users" not in msg and kc.ADMIN_API_SCOPE not in msg
    finally:
        _uninstall()
    _install(lambda r: httpx.Response(200, json={"token_type": "Bearer"}))
    try:
        _refuses(lambda: _run(kc.auth_header(_conn())), "no access token")
    finally:
        _uninstall()


def test_writes_are_refused_by_the_module():
    assert kc.group_editable({"id": PLAT}) == kc.WRITES_REFUSAL
    for fn in (kc.add_member, kc.remove_member):
        _refuses(lambda: _run(fn(_conn(writes_enabled=True), "Bearer t", PLAT, ANN)),
                 "not available yet")


# ── registration (directory_service) ──────────────────────────────────────────

def _clear():
    db = SessionLocal()
    db.query(ManagedDirectory).delete()
    db.commit()
    db.close()


def test_registration_rules_and_the_stored_row():
    orig = config_service.resolve_reference
    config_service.resolve_reference = lambda ref, workgroup=None: "good" if ref == REF else ""
    _clear()
    k = _install(_Keycloak())
    db = SessionLocal()
    try:
        p = lambda **kw: ds.idp_problem(db, provider="keycloak", **kw)  # noqa: E731
        assert "needs endpoint, tenant id, client id" in p(credentials_ref=REF)
        assert "server URL" in p(endpoint="http://sso.example.com", tenant_id=REALM,
                                 client_id="dashboard", credentials_ref=REF)
        assert "server URL" in p(endpoint="https://169.254.169.254", tenant_id=REALM,
                                 client_id="dashboard", credentials_ref=REF)
        assert "realm name" in p(endpoint=URL, tenant_id="a/b", client_id="dashboard",
                                 credentials_ref=REF)
        assert "not the secret itself" in p(endpoint=URL, tenant_id=REALM,
                                            client_id="dashboard", credentials_ref="good")
        assert "unknown Keycloak option" in p(endpoint=URL, tenant_id=REALM,
                                              client_id="dashboard", credentials_ref=REF,
                                              options={"x": 1})
        _refuses(lambda: _run(ds.register_idp(
            db, provider="keycloak", endpoint=URL, tenant_id=REALM, client_id="dashboard",
            credentials_ref=REF, writes_enabled=True, created_by="alice")),
            "read-only", ds.DirectoryError)
        assert k.calls == []
        row, result = _run(ds.register_idp(
            db, provider="keycloak", endpoint="sso.example.com/", tenant_id=REALM,
            client_id="dashboard", credentials_ref=REF, created_by="alice"))
        assert result["ok"]
        assert (row.endpoint, row.tenant_id, row.name) == (URL, REALM, f"sso.example.com {REALM}")
        assert row.credentials_ref == REF and not row.writes_enabled
        assert "good" not in json.dumps(ds.to_dict(row), default=str)
        assert "already registered" in p(endpoint=URL, tenant_id=REALM, client_id="other",
                                         credentials_ref=REF)
        assert p(endpoint="https://sso2.example.com", tenant_id=REALM, client_id="dashboard",
                 credentials_ref=REF) == ""            # same realm name, other server
        assert p(endpoint=URL, tenant_id="labrealm", client_id="dashboard",
                 credentials_ref=REF) == ""            # case matters in Keycloak
        _refuses(lambda: ds.update_idp(db, row, writes_enabled=True), "read-only",
                 ds.DirectoryError)
        db.refresh(row)
        assert not row.writes_enabled
        assert ds.update_idp(db, row, name="Lab SSO").name == "Lab SSO"
        row.writes_enabled = True        # even a row forced on is refused per group
        db.commit()
        _refuses(lambda: _run(ds.change_membership(row, group_id=PLAT, user_id=ANN,
                                                   action="add")),
                 "not available yet", ds.DirectoryError)
    finally:
        config_service.resolve_reference = orig
        _uninstall()
        db.close()
        _clear()


def test_options_endpoint_and_catalog_know_the_provider():
    from web_dashboard.api import directories as api
    from web_dashboard.services import entitle_directory_link, ps_directory_catalog
    out = api.idp_options(user=None)
    assert [x for x in out["providers"] if x["id"] == "keycloak"] == [
        {"id": "keycloak", "label": "Keycloak", "auth_modes": ["client_secret"], "options": []}]
    assert out["read_only_providers"] == ["keycloak"]
    assert ps_directory_catalog.IDP_PROVIDERS == ds.IDP_PROVIDERS
    assert entitle_directory_link.APPLICATION_HINTS["keycloak"] == ("keycloak",)


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
            traceback.print_exc()
    sys.exit(1 if failures else 0)
