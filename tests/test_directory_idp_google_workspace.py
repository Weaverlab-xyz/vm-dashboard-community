"""Google Workspace as a cloud identity provider (services/directory_idp/google_workspace).

Mocked only: every call goes to an httpx.MockTransport, so these pin what the module
sends, not what Google answers. What they pin:

- sign-in is the JWT-bearer grant: an RS256 assertion signed with the service account's
  key, ``sub`` the delegated admin, read scopes only unless writes are on, sent to the
  pinned token host whatever the key file's ``token_uri`` says;
- a missing delegation is reported as one, and a bad key is refused without echoing it;
- users, groups, members and a user's groups come from the pinned API host with
  ``customer=my_customer``, search uses the Directory API query syntax, and paging
  follows ``nextPageToken``;
- a page token or an id that is not in Google's alphabet is refused before any call;
- membership writes use the documented verbs, "already a member" and "not a member" are
  not errors, and change_membership still needs the per-directory toggle;
- registration validates the domain and the admin email, refuses a duplicate domain,
  and stores the credential's pointer, never the key;
- the keyless mode stores no credential, has the dashboard's GCP identity sign the same
  claims through the pinned IAM Credentials host as the named service account, and names
  the missing Token Creator grant when Google refuses.

Run: python tests/test_directory_idp_google_workspace.py   (or under pytest)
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

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="idp-gws-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-idp-gws-tests")

import httpx  # noqa: E402

from web_dashboard.database import Base, ManagedDirectory, SessionLocal, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import directory_service as ds  # noqa: E402
from web_dashboard.services.directory_idp import base  # noqa: E402
from web_dashboard.services.directory_idp import google_workspace as gws  # noqa: E402
from web_dashboard.services.directory_idp.base import IdPConnection, IdPError  # noqa: E402

TOKEN_CREATOR_ROLE = "roles/iam.serviceAccountTokenCreator"

Base.metadata.create_all(bind=engine)

ADMIN = "reader@example.com"
UID = "112233445566778899001"
GID = "03rdcrjn1abcdef"
REF = "bt_safe://Dashboard/gws-key"
SA = "dir-reader@my-project.iam.gserviceaccount.com"
DUP, GONE, LOCKED = "200000000000000000001", "200000000000000000002", "200000000000000000003"


def _run(coro):
    return asyncio.run(coro)


def _rsa_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


_PEM = _rsa_pem()


def _key_json(**kw):
    key = {"type": "service_account", "project_id": "p", "private_key_id": "kid-1",
           "private_key": _PEM, "client_email": "dash@p.iam.gserviceaccount.com",
           "client_id": "1234567890", "token_uri": "https://evil.example/token"}
    key.update(kw)
    return json.dumps(key)


def _conn(**kw):
    args = dict(directory_id="d1", provider="google_workspace", endpoint="example.com",
                tenant_id="", client_id=ADMIN, auth_mode="service_account_delegated",
                secret=_key_json())
    args.update(kw)
    return IdPConnection(**args)


class _Google:
    """Token endpoint plus a two-page user list, one group and its members."""

    def __init__(self, token_status=200, token_body=None):
        self.calls = []
        self.token_status = token_status
        self.token_body = token_body or {"access_token": "GAT", "expires_in": 3600,
                                         "token_type": "Bearer"}

    def __call__(self, req):
        self.calls.append(req)
        host, path, p = req.url.host, req.url.path, req.url.params
        if host == "oauth2.googleapis.com" and path == "/token":
            return httpx.Response(self.token_status, json=self.token_body)
        if host != "admin.googleapis.com" or not path.startswith("/admin/directory/v1/"):
            return httpx.Response(599, json={"message": f"unrouted {req.url}"})
        rest = path[len("/admin/directory/v1"):]
        if rest == "/users":
            if p.get("pageToken") == "page-2":
                return httpx.Response(200, json={"users": [
                    {"id": "2", "primaryEmail": "bo@example.com", "suspended": True,
                     "name": {"givenName": "Bo", "familyName": "Ek"}}]})
            return httpx.Response(200, json={"users": [
                {"id": UID, "primaryEmail": "ann@example.com", "suspended": False,
                 "name": {"fullName": "Ann Lee"}}], "nextPageToken": "page-2"})
        if rest == "/groups":
            if p.get("userKey"):
                if p.get("pageToken") == "g2":
                    return httpx.Response(200, json={"groups": [{"id": "g2id", "name": "B"}]})
                return httpx.Response(200, json={"groups": [{"id": GID, "name": "A"}],
                                                 "nextPageToken": "g2"})
            return httpx.Response(200, json={"groups": [
                {"id": GID, "email": "lab@example.com", "name": "Lab Admins",
                 "description": "lab"}]})
        if rest == f"/groups/{GID}":
            return httpx.Response(200, json={"id": GID, "name": "Lab Admins"})
        if rest == f"/groups/{GID}/members" and req.method == "POST":
            uid = json.loads(req.content)["id"]
            if uid == DUP:
                return httpx.Response(409, json={"error": {"code": 409,
                                                           "message": "Member already exists."}})
            if uid == LOCKED:
                return httpx.Response(403, json={"error": {"code": 403,
                                                           "message": "Not Authorized to access this resource/api"}})
            return httpx.Response(200, json={"id": uid, "role": "MEMBER"})
        if rest.startswith(f"/groups/{GID}/members/") and req.method == "DELETE":
            if rest.endswith(LOCKED):
                return httpx.Response(403, json={"error": {"code": 403,
                                                           "message": "Not Authorized to access this resource/api"}})
            if rest.endswith(GONE):
                return httpx.Response(404, json={"error": {"code": 404,
                                                           "message": "Resource Not Found: memberKey"}})
            return httpx.Response(204)
        if rest == f"/groups/{GID}/members":
            return httpx.Response(200, json={"members": [
                {"id": UID, "email": "ann@example.com", "type": "USER", "status": "ACTIVE"},
                {"id": "nest1", "email": "ops@example.com", "type": "GROUP"}]})
        return httpx.Response(404, json={"error": {"code": 404, "message": "Resource Not Found"}})


def _install(handler):
    base.transport = httpx.MockTransport(handler)
    return handler


def _uninstall():
    base.transport = None


def _refuses(fn, needle, exc=IdPError):
    try:
        fn()
    except exc as e:
        assert needle in str(e), str(e)
        return str(e)
    raise AssertionError(f"accepted; expected a refusal mentioning {needle!r}")


# ── sign-in ───────────────────────────────────────────────────────────────────

def test_sign_in_is_a_delegated_jwt_bearer_grant_to_the_pinned_host():
    import jwt
    g = _install(_Google())
    try:
        header, expires = _run(gws.auth_header(_conn()))
        assert header == "Bearer GAT" and expires > 0
        tok = g.calls[0]
        assert str(tok.url) == "https://oauth2.googleapis.com/token"   # not the key's token_uri
        form = parse_qs(tok.content.decode())
        assert form["grant_type"] == ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
        assertion = form["assertion"][0]
        assert jwt.get_unverified_header(assertion) == {"alg": "RS256", "typ": "JWT",
                                                       "kid": "kid-1"}
        claims = jwt.decode(assertion, options={"verify_signature": False})
        assert claims["iss"] == "dash@p.iam.gserviceaccount.com"
        assert claims["sub"] == ADMIN
        assert claims["aud"] == "https://oauth2.googleapis.com/token"
        assert claims["exp"] - claims["iat"] == 3600
        assert claims["scope"].split() == list(gws.READ_SCOPES)
        assert all(s.endswith(".readonly") for s in claims["scope"].split())
        # The member scope is asked for only while writes are on.
        assert gws.scopes(_conn(writes_enabled=True)).split() == [*gws.READ_SCOPES,
                                                                   gws.WRITE_SCOPE]
        assert gws.WRITE_SCOPE.endswith("/admin.directory.group.member")
    finally:
        _uninstall()


def test_missing_delegation_is_named_and_bad_keys_are_not_echoed():
    _install(_Google(token_status=401, token_body={
        "error": "unauthorized_client",
        "error_description": "Client is unauthorized to retrieve access tokens using this "
                             "method, or client not authorized for any of the scopes requested."}))
    try:
        msg = _refuses(lambda: _run(gws.auth_header(_conn())), "domain-wide delegation")
        assert "admin.directory.user.readonly" in msg
        _install(_Google(token_status=400, token_body={"error": "invalid_grant",
                                                       "error_description": "Invalid email or User ID"}))
        msg = _refuses(lambda: _run(gws.auth_header(_conn())), "HTTP 400")
        assert "Invalid email" in msg and "delegation" not in msg
        _install(_Google(token_body={"expires_in": 3600}))
        _refuses(lambda: _run(gws.auth_header(_conn())), "no access token")
    finally:
        _uninstall()
    for secret in ("TOPSECRET-not-json", json.dumps({"type": "authorized_user",
                                                     "client_secret": "TOPSECRET"}),
                   json.dumps(["TOPSECRET"])):
        msg = _refuses(lambda: _run(gws.auth_header(_conn(secret=secret))), "JSON key")
        assert "TOPSECRET" not in msg
    msg = _refuses(lambda: _run(gws.auth_header(_conn(
        secret=_key_json(private_key="TOPSECRET pem")))), "fresh JSON key")
    assert "TOPSECRET" not in msg
    _refuses(lambda: _run(gws.auth_header(_conn(client_id="not-an-email"))), "email")
    _refuses(lambda: _run(gws.auth_header(_conn(auth_mode="client_secret"))), "unsupported")


# ── reads ─────────────────────────────────────────────────────────────────────

def test_users_search_and_page_on_the_pinned_api():
    g = _install(_Google())
    try:
        conn = _conn(page_size=25)
        first = _run(gws.list_users(conn, "Bearer t", q="an"))
        req = g.calls[-1]
        assert (req.url.host, req.url.path) == ("admin.googleapis.com", "/admin/directory/v1/users")
        assert req.headers["Authorization"] == "Bearer t"
        p = req.url.params
        assert (p["customer"], p["maxResults"], p["query"]) == ("my_customer", "25", "an")
        assert first["items"] == [{"id": UID, "display_name": "Ann Lee",
                                   "login": "ann@example.com", "email": "ann@example.com",
                                   "enabled": True}]
        assert first["next"] == "page-2"
        second = _run(gws.list_users(conn, "Bearer t", cursor=first["next"]))
        assert g.calls[-1].url.params["pageToken"] == "page-2"
        assert second["items"][0]["display_name"] == "Bo Ek"
        assert second["items"][0]["enabled"] is False and second["next"] == ""
        # A phrase is quoted; query syntax in a term is stripped, not passed through.
        _run(gws.list_users(conn, "Bearer t", q="ann lee"))
        assert g.calls[-1].url.params["query"] == "'ann lee'"
        _run(gws.list_users(conn, "Bearer t", q="x' orgUnitPath='/*"))
        assert g.calls[-1].url.params["query"] == "'x orgUnitPath/'"
        _run(gws.list_users(conn, "Bearer t", q="'*'"))
        assert "query" not in g.calls[-1].url.params
    finally:
        _uninstall()


def test_groups_members_and_a_users_groups():
    g = _install(_Google())
    try:
        conn = _conn()
        out = _run(gws.list_groups(conn, "Bearer t", q="Lab"))
        assert g.calls[-1].url.params["query"] == "name:Lab*"
        assert out["items"][0]["name"] == "Lab Admins" and out["items"][0]["kind"] == "group"
        _run(gws.list_groups(conn, "Bearer t", q="Lab Admins"))
        assert g.calls[-1].url.params["query"] == "name:'Lab Admins'"
        grp = _run(gws.get_group(conn, "Bearer t", GID))
        assert grp["id"] == GID and grp["editable"] is True
        members = _run(gws.group_members(conn, "Bearer t", GID))
        assert g.calls[-1].url.path == f"/admin/directory/v1/groups/{GID}/members"
        assert [m["display_name"] for m in members["items"]] == ["ann@example.com",
                                                                  "ops@example.com (group)"]
        assert members["items"][0]["enabled"] is True and members["items"][1]["enabled"] is None
        mine = _run(gws.user_groups(conn, "Bearer t", UID))
        assert [x["id"] for x in mine["items"]] == [GID, "g2id"] and mine["next"] == ""
        assert g.calls[-1].url.params["userKey"] == UID
        assert "customer" not in g.calls[-1].url.params     # userKey and customer conflict
        assert all(c.url.host in ("admin.googleapis.com", "oauth2.googleapis.com")
                   for c in g.calls)
        info = _run(gws.test(conn, "Bearer t"))
        assert info["ok"] and ADMIN in info["detail"] and "group.member" in info["detail"]
        assert "Writes are on" in _run(gws.test(_conn(writes_enabled=True), "Bearer t"))["detail"]
    finally:
        _uninstall()


def test_bad_ids_and_page_tokens_never_reach_google():
    g = _install(_Google())
    try:
        conn = _conn()
        for call in (lambda: gws.get_group(conn, "Bearer t", "../users"),
                     lambda: gws.group_members(conn, "Bearer t", "a@b.com"),
                     lambda: gws.user_groups(conn, "Bearer t", "1 OR 1"),
                     lambda: gws.list_users(conn, "Bearer t", cursor="https://evil.example/x?y"),
                     lambda: gws.list_groups(conn, "Bearer t", cursor="tok&customer=other")):
            try:
                _run(call())
            except IdPError:
                continue
            raise AssertionError("a bad id or cursor was accepted")
        assert g.calls == []
    finally:
        _uninstall()


def test_membership_writes_use_the_documented_verbs():
    assert gws.group_editable({"id": GID}) == ""
    g = _install(_Google())
    try:
        conn = _conn(writes_enabled=True)
        assert _run(gws.add_member(conn, "Bearer t", GID, UID)) == {"changed": True}
        req = g.calls[-1]
        assert (req.method, req.url.path) == ("POST", f"/admin/directory/v1/groups/{GID}/members")
        assert json.loads(req.content) == {"id": UID, "role": "MEMBER"}
        assert _run(gws.add_member(conn, "Bearer t", GID, DUP)) == {"changed": False}
        assert _run(gws.remove_member(conn, "Bearer t", GID, UID)) == {"changed": True}
        req = g.calls[-1]
        assert (req.method, req.url.path) == ("DELETE",
                                              f"/admin/directory/v1/groups/{GID}/members/{UID}")
        assert _run(gws.remove_member(conn, "Bearer t", GID, GONE)) == {"changed": False}
        _refuses(lambda: _run(gws.add_member(conn, "Bearer t", GID, LOCKED)), "HTTP 403")
        _refuses(lambda: _run(gws.remove_member(conn, "Bearer t", GID, LOCKED)), "HTTP 403")
        before = len(g.calls)
        for gid, uid in (("../x", UID), (GID, "a@b.com")):
            for fn in (gws.add_member, gws.remove_member):
                _refuses(lambda: _run(fn(conn, "Bearer t", gid, uid)), "not a Google")
        assert len(g.calls) == before
    finally:
        _uninstall()


def test_turning_writes_on_without_the_member_scope_names_it():
    _install(_Google(token_status=401, token_body={
        "error": "unauthorized_client",
        "error_description": "Client is unauthorized to retrieve access tokens using this "
                             "method, or client not authorized for any of the scopes requested."}))
    try:
        msg = _refuses(lambda: _run(gws.auth_header(_conn(writes_enabled=True))),
                       "domain-wide delegation")
        assert gws.WRITE_SCOPE in msg and "writes are on" in msg
        msg = _refuses(lambda: _run(gws.auth_header(_conn())), "domain-wide delegation")
        assert gws.WRITE_SCOPE not in msg
    finally:
        _uninstall()


def test_domain_and_admin_validation():
    assert gws.normalize_domain("Example.COM") == "example.com"
    assert gws.normalize_domain("https://example.com/") == "example.com"
    assert gws.normalize_domain("corp.example.co.uk.") == "corp.example.co.uk"
    for bad in ("", "localhost", "10.0.0.1", "example.com/x", "exa mple.com", "-a.com"):
        assert gws.normalize_domain(bad) == "", bad
    assert gws.valid_admin(ADMIN)
    assert not gws.valid_admin("reader") and not gws.valid_admin("a@b@c")


# ── keyless (dashboard_gcp) ───────────────────────────────────────────────────

class _Keyless(_Google):
    """Adds the IAM Credentials signJwt endpoint."""

    def __init__(self, sign_status=200, **kw):
        super().__init__(**kw)
        self.sign_status = sign_status

    def __call__(self, req):
        if req.url.host == "iamcredentials.googleapis.com":
            self.calls.append(req)
            if self.sign_status != 200:
                return httpx.Response(self.sign_status, json={"error": {
                    "code": self.sign_status, "message": "Permission 'iam.serviceAccounts."
                    "signJwt' denied on resource (or it may not exist)."}})
            return httpx.Response(200, json={"keyId": "k", "signedJwt": "SIGNED.BY.GOOGLE"})
        return super().__call__(req)


def _keyless_conn(**kw):
    args = dict(auth_mode="dashboard_gcp", secret="", options={"service_account": SA})
    args.update(kw)
    return _conn(**args)


def _with_dashboard_token(fn, token="DASH-TOKEN"):
    orig = gws._dashboard_token
    if isinstance(token, Exception):
        def boom():
            raise token
        gws._dashboard_token = boom
    else:
        gws._dashboard_token = lambda: token
    try:
        return fn()
    finally:
        gws._dashboard_token = orig


def test_keyless_signs_through_iam_credentials_as_the_service_account():
    g = _install(_Keyless())
    try:
        header, _ = _with_dashboard_token(lambda: _run(gws.auth_header(_keyless_conn())))
        assert header == "Bearer GAT"
        sign, tok = g.calls
        assert str(sign.url) == ("https://iamcredentials.googleapis.com/v1/projects/-/"
                                 f"serviceAccounts/{SA}:signJwt")
        assert sign.headers["Authorization"] == "Bearer DASH-TOKEN"
        claims = json.loads(json.loads(sign.content)["payload"])
        assert claims["iss"] == SA and claims["sub"] == ADMIN
        assert claims["aud"] == "https://oauth2.googleapis.com/token"
        assert claims["scope"].split() == list(gws.READ_SCOPES)
        assert str(tok.url) == "https://oauth2.googleapis.com/token"
        assert parse_qs(tok.content.decode())["assertion"] == ["SIGNED.BY.GOOGLE"]
        assert b"DASH-TOKEN" not in tok.content     # the dashboard's token stays with IAM
    finally:
        _uninstall()


def test_keyless_refusals_name_what_is_missing():
    g = _install(_Keyless(sign_status=403))
    try:
        msg = _with_dashboard_token(lambda: _refuses(
            lambda: _run(gws.auth_header(_keyless_conn())), TOKEN_CREATOR_ROLE))
        assert SA in msg and "DASH-TOKEN" not in msg
        _install(_Keyless(sign_status=500))
        _with_dashboard_token(lambda: _refuses(
            lambda: _run(gws.auth_header(_keyless_conn())), "HTTP 500"))
        before = len(g.calls)
        msg = _with_dashboard_token(lambda: _refuses(
            lambda: _run(gws.auth_header(_keyless_conn())), "no usable GCP identity"),
            token=RuntimeError("no ADC at /secret/path"))
        assert "/secret/path" not in msg and "RuntimeError" in msg
        for bad in ("", "a@b.com", "x@evil.example/../.iam.gserviceaccount.com"):
            _with_dashboard_token(lambda: _refuses(lambda: _run(gws.auth_header(
                _keyless_conn(options={"service_account": bad}))), "service account"))
        assert len(g.calls) == before          # refused before any call
    finally:
        _uninstall()


def test_keyless_uses_the_dashboards_gcp_token_and_needs_a_signed_jwt():
    from web_dashboard.services import gcp_service
    orig = gcp_service.gke_get_token
    gcp_service.gke_get_token = lambda: "FROM-GCP-SERVICE"
    try:
        assert gws._dashboard_token() == "FROM-GCP-SERVICE"
    finally:
        gcp_service.gke_get_token = orig

    class _NoJwt(_Keyless):
        def __call__(self, req):
            if req.url.host == "iamcredentials.googleapis.com":
                return httpx.Response(200, json={"keyId": "k"})
            return super().__call__(req)
    _install(_NoJwt())
    try:
        _with_dashboard_token(lambda: _refuses(
            lambda: _run(gws.auth_header(_keyless_conn())), "no signed token"))
    finally:
        _uninstall()


def test_keyless_registration_stores_no_credential():
    _clear()
    _install(_Keyless())
    db = SessionLocal()
    try:
        row, result = _with_dashboard_token(lambda: _run(ds.register_idp(
            db, provider="google_workspace", endpoint="example.com", client_id=ADMIN,
            auth_mode="dashboard_gcp", options={"service_account": SA},
            credentials_ref="bt_safe://ignored", created_by="alice")))
        assert result["ok"] and row.credentials_ref is None
        assert row.auth_mode == "dashboard_gcp"
        assert json.loads(row.options) == {"service_account": SA}
        assert ds.to_dict(row)["credential_kind"] == "dashboard_gcp"
    finally:
        _uninstall()
        db.close()
        _clear()


# ── registration (directory_service) ──────────────────────────────────────────

def _clear():
    db = SessionLocal()
    db.query(ManagedDirectory).delete()
    db.commit()
    db.close()


def test_registration_rules_and_the_stored_row():
    orig = config_service.resolve_reference
    config_service.resolve_reference = lambda ref, workgroup=None: (
        _key_json() if ref == REF else "")
    _clear()
    g = _install(_Google())
    db = SessionLocal()
    try:
        p = lambda **kw: ds.idp_problem(db, provider="google_workspace", **kw)  # noqa: E731
        assert "needs endpoint, client id" in p(credentials_ref=REF)
        assert "primary domain" in p(endpoint="10.0.0.1", client_id=ADMIN, credentials_ref=REF)
        assert "email address" in p(endpoint="example.com", client_id="reader",
                                    credentials_ref=REF)
        assert "signs in with" in p(endpoint="example.com", client_id=ADMIN,
                                    auth_mode="client_secret", credentials_ref=REF)
        assert "not the secret itself" in p(endpoint="example.com", client_id=ADMIN,
                                            credentials_ref=_key_json())
        assert "unknown Google Workspace option" in p(endpoint="example.com", client_id=ADMIN,
                                                      credentials_ref=REF,
                                                      options={"customer": "C01"})
        # Keyless: no credential, but the service account to sign as is required.
        k = lambda **o: p(endpoint="example.com", client_id=ADMIN,  # noqa: E731
                          auth_mode="dashboard_gcp", **o)
        assert "delegated service account" in k()
        assert "delegated service account" in k(options={"service_account": "a@b.com"})
        assert k(options={"service_account": SA}) == ""
        assert p(endpoint="https://Example.com", client_id="Reader@Example.com",
                 credentials_ref=REF) == ""
        row, result = _run(ds.register_idp(
            db, provider="google_workspace", endpoint="https://Example.com/",
            client_id="Reader@Example.com", credentials_ref=REF, created_by="alice"))
        assert result["ok"]
        assert (row.name, row.endpoint, row.client_id) == ("example.com", "example.com", ADMIN)
        assert row.auth_mode == "service_account_delegated" and not row.writes_enabled
        assert row.credentials_ref == REF
        assert "PRIVATE KEY" not in json.dumps(ds.to_dict(row), default=str)
        assert ds.to_dict(row)["is_idp"] is True
        assert "already registered" in p(endpoint="example.com", client_id="other@example.com",
                                         credentials_ref=REF)
        # Writes stay off until the toggle; then the sign-in asks for the member scope.
        _refuses(lambda: _run(ds.change_membership(row, group_id=GID, user_id=UID,
                                                   action="add")),
                 "writes are off", ds.DirectoryError)
        assert ds.update_idp(db, row, name="Example Workspace").name == "Example Workspace"
        assert ds.update_idp(db, row, writes_enabled=True).writes_enabled
        out = _run(ds.change_membership(row, group_id=GID, user_id=UID, action="add"))
        assert out == {"group_id": GID, "group_name": "Lab Admins", "user_id": UID,
                       "action": "add", "changed": True}
        token_reqs = [c for c in g.calls if c.url.host == "oauth2.googleapis.com"]
        import jwt
        claims = jwt.decode(parse_qs(token_reqs[-1].content.decode())["assertion"][0],
                            options={"verify_signature": False})
        assert gws.WRITE_SCOPE in claims["scope"].split()
    finally:
        config_service.resolve_reference = orig
        _uninstall()
        db.close()
        _clear()


def test_options_endpoint_and_catalog_know_the_provider():
    from web_dashboard.api import directories as api
    from web_dashboard.services import entitle_directory_link, ps_directory_catalog
    out = api.idp_options(user=None)
    gw = [x for x in out["providers"] if x["id"] == "google_workspace"]
    assert gw == [{"id": "google_workspace", "label": "Google Workspace",
                   "auth_modes": ["service_account_delegated", "dashboard_gcp"],
                   "options": ["service_account"]}]
    assert out["google_workspace_scopes"] == list(gws.READ_SCOPES)
    assert out["google_workspace_write_scope"] == gws.WRITE_SCOPE
    assert "google_workspace" not in out["read_only_providers"]
    assert "google_workspace" in ps_directory_catalog.IDP_PROVIDERS
    assert ps_directory_catalog.IDP_PROVIDERS == ds.IDP_PROVIDERS
    assert "google workspace" in entitle_directory_link.APPLICATION_HINTS["google_workspace"]


def test_group_reach_counts_users_through_nested_groups_and_pages():
    big = "bigid"
    calls = []

    def handler(r):
        calls.append(r)
        p, q = r.url.path, r.url.params
        if p.endswith("/groups"):
            assert q["customer"] == "my_customer"
            rows = {"name:'Lab Admins'": [{"id": GID, "name": "Lab Admins"},
                                          {"id": "other", "name": "Lab Admins Old"}],
                    "name:'Twins'": [{"id": "t1", "name": "Twins"}, {"id": "t2", "name": "twins"}],
                    "name:'Big'": [{"id": big, "name": "Big"}]}.get(q["query"], [])
            return httpx.Response(200, json={"groups": rows})
        if p.endswith(f"/groups/{GID}/members"):
            assert q["includeDerivedMembership"] == "true"
            if q.get("pageToken") == "p2":
                return httpx.Response(200, json={"members": [{"id": "u3", "type": "USER"}]})
            return httpx.Response(200, json={"nextPageToken": "p2", "members": [
                {"id": "u1", "type": "USER"}, {"id": "u2", "type": "user"},
                {"id": "nest", "type": "GROUP"}, {"id": "c", "type": "CUSTOMER"}]})
        if p.endswith(f"/groups/{big}/members"):
            return httpx.Response(200, json={"nextPageToken": "more",
                                             "members": [{"id": "u", "type": "USER"}]})
        return httpx.Response(404, json={"error": {"code": 404, "message": "Resource Not Found"}})
    _install(handler)
    try:
        out = _run(gws.group_reach(_conn(), "Bearer t",
                                   ["Lab Admins", "Twins", "Gone", "Big", "bad:name", "Lab Admins"]))
    finally:
        _uninstall()
    # "Lab Admins Old" matched the word search but is not the name: one exact match.
    assert out["Lab Admins"] == {"state": "ok", "id": GID, "count": 3, "at_least": False}
    assert out["Twins"] == {"state": "ambiguous"} and out["Gone"] == {"state": "not_found"}
    assert out["bad:name"] == {"state": "not_counted"}
    assert out["Big"] == {"state": "ok", "id": big, "count": gws.MAX_REACH_PAGES, "at_least": True}
    assert sum(c.url.path.endswith(f"/groups/{big}/members") for c in calls) == gws.MAX_REACH_PAGES
    assert all(c.method == "GET" for c in calls)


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

