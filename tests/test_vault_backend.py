"""HashiCorp Vault as a read-only secrets backend (services/vault_service), preview.

The mock below is shaped on what a real Vault 2.2.2 answered during development (mount
lookups, KV v1 and v2 reads, metadata, AppRole sign-in, token lookup and error bodies),
but these run against httpx.MockTransport only. What they pin:

- a ``vault://`` reference is the full path, mount included, with an optional ``#field``;
  the mount is found with ``sys/internal/ui/mounts/<path>``, as the Vault CLI does;
- only a KV mount is read. A path on any other engine is refused before anything is read
  from it, because a credential engine behind a reference would issue a credential on
  every resolution (the trap in docs/design/identity-and-platform-gaps.md §3.2);
- KV v2 reads ``<mount>/data/<path>`` and dates the secret from ``<mount>/metadata``;
  KV v1 reads ``<mount>/<path>`` and has no date;
- the address must be HTTPS and not loopback, link-local or unroutable; the namespace
  header is sent when set; the preview flag off means nothing calls Vault;
- AppRole signs in once, keeps the token, and signs in again once after a 403;
- the sign-in secrets cannot be vault:// references, at save time or at read time;
- Vault is not yet a storage backend, migration target or Windows-password store;
- the backend is registered in the reference prefix, hygiene, dispatch and preview lists.

Run: python tests/test_vault_backend.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="vault-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-vault-backend-tests")

import httpx  # noqa: E402

from web_dashboard.database import Base, SecretVault, SessionLocal, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import secrets_backend_service as sbs  # noqa: E402
from web_dashboard.services import vault_service as vs  # noqa: E402

Base.metadata.create_all(bind=engine)

ADDR = "https://vault.example.com:8200"
TOKEN = "hvs.dashboard-token"
ROLE_ID = "6d3c8f2a-role"
SECRET_ID = "fake-sid"

_MOUNTS = {"secret": ("kv", "2"), "kv1": ("kv", "1"), "team/kv": ("kv", "2"),
           "dbcreds": ("database", None), "aws": ("aws", None)}
_KV2 = {("secret", "dashboard/db"): {"username": "app", "password": "s3cr3t", "port": 5432},
        ("team/kv", "app"): {"key": "nested"}}
_KV1 = {("kv1", "legacy"): {"pw": "old"}}


def _errors(status, *msgs):
    if len(msgs) > 1:
        text = f"{len(msgs)} errors occurred:\n" + "".join(f"\t* {m}\n" for m in msgs) + "\n"
        return httpx.Response(status, json={"errors": [text]})
    return httpx.Response(status, json={"errors": list(msgs)})


class _Vault:
    """A Vault with the mounts above. ``allowed`` is the set of path prefixes the
    dashboard's token may read; a token in ``revoked`` answers 403."""

    def __init__(self, allowed=("secret/dashboard", "kv1", "team/kv", "dbcreds", "aws")):
        self.allowed = allowed
        self.calls = []
        self.logins = 0
        self.revoked = set()
        self.deleted = set()

    def _ok_token(self, req):
        tok = req.headers.get("X-Vault-Token", "")
        return tok and tok not in self.revoked and tok != "hvs.bad"

    def _may(self, path):
        return any(path == a or path.startswith(a + "/") for a in self.allowed)

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path
        assert path.startswith("/v1/"), path
        path = path[4:]
        if path.startswith("auth/") and path.endswith("/login"):
            body = json.loads(req.content)
            if (body.get("role_id"), body.get("secret_id")) != (ROLE_ID, SECRET_ID):
                return _errors(400, "invalid role or secret ID")
            self.logins += 1
            return httpx.Response(200, json={"auth": {
                "client_token": f"hvs.approle-{self.logins}", "lease_duration": 1200,
                "policies": ["default", "dashboard-read"]}})
        if not self._ok_token(req):
            return _errors(403, "permission denied", "invalid token")
        if path == "auth/token/lookup-self":
            pol = ["root"] if req.headers["X-Vault-Token"] == "root" else ["default", "dashboard-read"]
            return httpx.Response(200, json={"data": {
                "policies": pol, "ttl": 0 if pol == ["root"] else 86340,
                "display_name": "token-dashboard"}})
        if path.startswith("sys/internal/ui/mounts/"):
            full = path[len("sys/internal/ui/mounts/"):]
            if not self._may(full):
                return _errors(403, "preflight capability check returned 403, please ensure "
                                    "client's policies grant access to the path")
            for mount in sorted(_MOUNTS, key=len, reverse=True):
                if full == mount or full.startswith(mount + "/"):
                    mtype, ver = _MOUNTS[mount]
                    opts = {"version": ver} if ver else None
                    return httpx.Response(200, json={"data": {
                        "path": mount + "/", "type": mtype, "options": opts}})
            return _errors(403, "permission denied")
        for (mount, rest), data in _KV2.items():
            if path == f"{mount}/data/{rest}":
                if (mount, rest) in self.deleted:
                    return httpx.Response(404, json={"data": {"data": None, "metadata": {
                        "deletion_time": "2026-12-19T21:34:47.1Z", "version": 1}}})
                return httpx.Response(200, json={"data": {"data": data, "metadata": {
                    "version": 3}}})
            if path == f"{mount}/metadata/{rest}":
                return httpx.Response(200, json={"data": {
                    "created_time": "2026-01-02T03:04:05.123456789Z",
                    "updated_time": "2026-12-19T21:34:46.674228541Z"}})
        for (mount, rest), data in _KV1.items():
            if path == f"{mount}/{rest}":
                return httpx.Response(200, json={"data": data})
        if path.startswith("secret/data/"):
            return httpx.Response(404, json={"errors": []})
        # Anything else (a credential engine) must never be reached.
        raise AssertionError(f"the dashboard called {path}")


def _install(v=None, **cfg):
    v = v or _Vault()
    vs.transport = httpx.MockTransport(v)
    base = {"vault_enabled": "1", "vault_addr": ADDR, "vault_auth_mode": "token",
            "vault_token": TOKEN, "vault_namespace": "", "vault_ca_cert": "",
            "vault_approle_mount": "approle", "vault_approle_role_id": "",
            "vault_approle_secret_id": ""}
    base.update(cfg)
    config_service.set_many(base)
    vs.reset()
    return v


def _uninstall():
    vs.transport = None
    config_service.set("vault_enabled", "0")
    vs.reset()


def _refuses(fn, text, exc=vs.VaultError):
    try:
        fn()
    except exc as e:
        assert text in str(e), f"{text!r} not in {e!s}"
        return str(e)
    raise AssertionError(f"expected a refusal mentioning {text!r}")


# ── the address and the reference ─────────────────────────────────────────────

def test_the_address_must_be_https_and_not_this_machine():
    assert vs.normalize_addr("https://Vault.Example.com:8200/v1/") == ADDR
    assert vs.normalize_addr("https://10.0.0.5:8200") == "https://10.0.0.5:8200"
    assert vs.normalize_addr("https://vault.example.com/prefix") == \
        "https://vault.example.com/prefix"
    for bad, why in (("http://vault.example.com", "https://"),
                     ("https://user:pw@vault.example.com", "user name"),
                     ("https://vault.example.com?x=1", "query"),
                     ("https://localhost:8200", "is this machine"),
                     ("https://127.0.0.1:8200", "loopback"),
                     ("https://169.254.169.254", "link-local"),
                     ("https://0.0.0.0", "unroutable"),
                     ("https://vault.example.com:99999", "port"),
                     ("https://vault.example.com/a b", "path"),
                     ("https://ex_ample:8200", "needs a host name")):
        _refuses(lambda: vs.normalize_addr(bad), why)


def test_a_reference_is_a_full_path_with_an_optional_field():
    assert vs.parse_ref("secret/app/db#password") == ("secret/app/db", "password")
    assert vs.parse_ref("/secret/app/db/") == ("secret/app/db", "")
    for bad in ("", "#f", "secret", "secret/../sys", "secret/./x", "secret/a b",
                "secret/x#bad/field"):
        _refuses(lambda: vs.parse_ref(bad), "vault://")


# ── reading ───────────────────────────────────────────────────────────────────

def test_kv_reads_resolve_through_config_service():
    v = _install()
    try:
        r = config_service.resolve_reference
        assert r("vault://secret/dashboard/db#password") == "s3cr3t"
        assert r("vault://secret/dashboard/db#port") == "5432"
        assert json.loads(r("vault://secret/dashboard/db")) == _KV2[("secret", "dashboard/db")]
        assert r("vault://kv1/legacy#pw") == "old"
        assert r("vault://team/kv/app#key") == "nested"
        paths = [c.url.path for c in v.calls]
        assert "/v1/secret/data/dashboard/db" in paths
        assert "/v1/kv1/legacy" in paths and "/v1/team/kv/data/app" in paths
        assert all(c.headers["X-Vault-Token"] == TOKEN for c in v.calls)
        assert all("X-Vault-Namespace" not in c.headers for c in v.calls)
        # One mount lookup per path: the second read of the same path skips it.
        before = len(v.calls)
        vs.read("secret/dashboard/db#username")
        assert [c.url.path for c in v.calls[before:]] == ["/v1/secret/data/dashboard/db"]
    finally:
        _uninstall()


def test_a_credential_engine_is_refused_before_it_is_read():
    _install()
    try:
        msg = _refuses(lambda: vs.read("dbcreds/creds/app"), "not a KV store")
        assert "database engine at dbcreds/" in msg and "issue a new credential" in msg
        _refuses(lambda: vs.read("aws/creds/deploy"), "aws engine")
        # Resolution fails soft, like every other backend: the value is "".
        assert config_service.resolve_reference("vault://dbcreds/creds/app") == ""
    finally:
        _uninstall()


def test_missing_and_refused_reads_say_which():
    v = _install()
    try:
        _refuses(lambda: vs.read("secret/dashboard/db#nope"), "has no field 'nope'")
        _refuses(lambda: vs.read("secret/dashboard/missing#x"), "no secret at")
        _KV2[("secret", "dashboard/gone")] = {"k": "v"}
        v.deleted.add(("secret", "dashboard/gone"))
        _refuses(lambda: vs.read("secret/dashboard/gone#k"), "has been deleted")
        msg = _refuses(lambda: vs.read("secret/other/x#a"), "HTTP 403")
        assert "policy that allows reading this path" in msg
        _install(v, vault_token="hvs.bad")
        msg = _refuses(lambda: vs.test_connection(), "HTTP 403")
        assert msg.endswith("— permission denied; invalid token"), msg
    finally:
        _KV2.pop(("secret", "dashboard/gone"), None)
        _uninstall()


def test_describe_reads_kv2_metadata_and_kv1_has_no_date():
    from datetime import datetime
    _install()
    try:
        assert sbs.describe_sync("vault", "secret/dashboard/db#password") == \
            datetime(2026, 12, 19, 21, 34, 46, 674228)
        assert sbs.describe_sync("vault", "kv1/legacy#pw") is None
        assert vs._parse_time("2026-12-19T21:34:46Z") == datetime(2026, 12, 19, 21, 34, 46)
        assert vs._parse_time("2026-12-19T15:00:00.5-06:00") == \
            datetime(2026, 12, 19, 21, 0, 0, 500000)
        assert vs._parse_time("yesterday") is None and vs._parse_time(None) is None
    finally:
        _uninstall()


def test_preview_off_means_nothing_calls_vault():
    v = _install()
    try:
        config_service.set("vault_enabled", "0")
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "turned off")
        _refuses(lambda: vs.test_connection(), "turned off")
        assert vs.describe("secret/dashboard/db") is None
        assert v.calls == []
    finally:
        _uninstall()


def test_the_namespace_header_is_sent_when_set():
    v = _install(vault_namespace="admin/team-a")
    try:
        vs.read("secret/dashboard/db#username")
        assert {c.headers.get("X-Vault-Namespace") for c in v.calls} == {"admin/team-a"}
        config_service.set("vault_namespace", "a/../b")
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "namespace")
    finally:
        _uninstall()


def test_a_registered_vault_routes_the_read_to_its_address():
    from web_dashboard.services import secret_vault_service as svs
    v = _install()
    db = SessionLocal()
    try:
        _refuses(lambda: svs.upsert(db, "lab2", "vault", "https://127.0.0.1:8200", None),
                 "loopback", svs.VaultError)
        row = svs.upsert(db, "lab2", "vault", "https://vault2.example.com:8200/v1/", None)
        assert row["endpoint"] == "https://vault2.example.com:8200"
        assert config_service.resolve_reference("vault://lab2/secret/dashboard/db#username") \
            == "app"
        assert {c.url.host for c in v.calls} == {"vault2.example.com"}
    finally:
        db.query(SecretVault).delete()
        db.commit()
        db.close()
        _uninstall()


# ── sign-in ───────────────────────────────────────────────────────────────────

def test_approle_signs_in_once_and_again_after_a_403():
    v = _install(vault_auth_mode="approle", vault_approle_role_id=ROLE_ID,
                 vault_approle_secret_id=SECRET_ID)
    try:
        assert vs.read("secret/dashboard/db#password") == "s3cr3t"
        assert vs.read("kv1/legacy#pw") == "old"
        assert v.logins == 1
        login = next(c for c in v.calls if c.url.path == "/v1/auth/approle/login")
        assert "X-Vault-Token" not in login.headers
        assert json.loads(login.content) == {"role_id": ROLE_ID, "secret_id": SECRET_ID}
        v.revoked.add("hvs.approle-1")
        assert vs.read("secret/dashboard/db#username") == "app"
        assert v.logins == 2
        assert v.calls[-1].headers["X-Vault-Token"] == "hvs.approle-2"
        assert "AppRole" in vs.test_connection()["message"]
        config_service.set("vault_approle_secret_id", "wrong")
        vs.reset()
        msg = _refuses(lambda: vs.read("kv1/legacy#pw"), "AppRole sign-in was refused")
        assert "invalid role or secret ID" in msg
    finally:
        _uninstall()


def test_a_sign_in_secret_cannot_live_in_vault():
    v = _install(vault_token="vault://secret/dashboard/db#password")
    try:
        _refuses(lambda: vs.read("kv1/legacy#pw"), "cannot itself be a vault:// reference")
        _install(v, vault_auth_mode="approle", vault_approle_role_id=ROLE_ID,
                 vault_approle_secret_id="vault://secret/x#y")
        _refuses(lambda: vs.test_connection(), "cannot itself be a vault:// reference")
        assert v.calls == []
    finally:
        _uninstall()


def test_test_reports_policies_and_warns_about_a_root_token():
    _install()
    try:
        out = vs.test_connection()
        assert out["ok"] and out["policies"] == ["default", "dashboard-read"]
        assert "expires in 1439 min" in out["message"]
        _install(vault_token="root")
        msg = vs.test_connection()["message"]
        assert "does not expire" in msg and "This is a root token" in msg
        config_service.set_many({"vault_token": "", "vault_addr": ""})
        msg = _refuses(lambda: vs.test_connection(), "Set the Vault address, the Vault token")
        assert msg.endswith("save, then test.")
    finally:
        _uninstall()


def test_an_untrusted_certificate_names_the_fix():
    def boom(req):
        raise httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    _install()
    vs.transport = httpx.MockTransport(boom)
    try:
        _refuses(lambda: vs.test_connection(), "Paste the CA certificate")
        vs.transport = httpx.MockTransport(lambda r: (_ for _ in ()).throw(
            httpx.ConnectError("refused")))
        _refuses(lambda: vs.test_connection(), "could not be reached (ConnectError)")
    finally:
        _uninstall()


def test_a_bad_ca_certificate_is_refused_before_any_call():
    _install(vault_ca_cert="not a certificate")
    vs.transport = None
    try:
        _refuses(lambda: vs.test_connection(), "not a PEM certificate")
    finally:
        _uninstall()


def test_a_valid_ca_certificate_is_added_to_the_bundle():
    import datetime as dt
    import ssl
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Lab Vault CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    _install(vault_ca_cert=pem)
    try:
        ctx = vs._verify()
        assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
        assert any(c["subject"] == ((("commonName", "Lab Vault CA"),),)
                   for c in ctx.get_ca_certs())
        config_service.set("vault_ca_cert", "")
        assert vs._verify() is not False
    finally:
        _uninstall()


def test_each_refusal_names_its_cause():
    def answer(status, body=None):
        def handler(req):
            if req.url.path.startswith("/v1/sys/internal/ui/mounts/"):
                return httpx.Response(200, json={"data": {"path": "secret/", "type": "kv",
                                                          "options": {"version": "2"}}})
            return httpx.Response(status, json=body if body is not None else {"errors": []})
        return handler
    _install()
    try:
        for status, text in ((404, "no secret at"), (503, "sealed"), (429, "rate-limited"),
                             (412, "performance standby"), (500, "HTTP 500")):
            vs.transport = httpx.MockTransport(answer(status))
            vs.reset()
            _refuses(lambda: vs.read("secret/dashboard/db#x"), text)
        vs.transport = httpx.MockTransport(answer(200, {"data": {"data": ["a", "list"]}}))
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "did not hold a key/value secret")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(500, text="<html>"))
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "Finding the mount for")
        _install()
        _refuses(lambda: vs._addr_for("nope"), "No Vault is registered as 'nope'")
        config_service.set("vault_auth_mode", "userpass")
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "Unknown Vault sign-in method")
        config_service.set_many({"vault_auth_mode": "approle", "vault_approle_role_id": ""})
        assert vs.missing_settings() == ["the AppRole role ID", "the AppRole secret ID"]
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "needs a role ID and a secret ID")
        config_service.set_many({"vault_approle_role_id": ROLE_ID,
                                 "vault_approle_secret_id": SECRET_ID,
                                 "vault_approle_mount": "app role"})
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "AppRole mount may hold only")
        config_service.set("vault_approle_mount", "approle")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"auth": {}}))
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "returned no token")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(500, json={}))
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "The AppRole sign-in failed (HTTP 500)")
        config_service.set_many({"vault_auth_mode": "token", "vault_token": ""})
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "Set the Vault token")
        config_service.set("vault_addr", "")
        _refuses(lambda: vs.read("secret/dashboard/db#x"), "Set the Vault address")
        assert vs._host_refusal("") == "not a host name or IP address"
    finally:
        _uninstall()


def test_describe_fails_soft():
    _install()
    vs.transport = httpx.MockTransport(lambda r: (
        httpx.Response(200, json={"data": {"path": "secret/", "type": "kv",
                                           "options": {"version": "2"}}})
        if "/ui/mounts/" in r.url.path else httpx.Response(403, json={"errors": ["no"]})))
    try:
        assert sbs.describe_sync("vault", "secret/dashboard/db") is None
        _refuses(lambda: sbs.test_sync("vault"), "HTTP 403")
    finally:
        _uninstall()


# ── the API edges ─────────────────────────────────────────────────────────────

def test_the_settings_panel_checks_what_it_stores():
    from fastapi import HTTPException
    from web_dashboard.api import setup as setup_api
    orig = setup_api._require_admin
    setup_api._require_admin = lambda request: "tester"
    _install()
    try:
        save = lambda **kw: setup_api.patch_feature_config("vault", dict(kw), None)  # noqa: E731
        save(vault_addr="https://vault.example.com:8200/v1/", vault_auth_mode="AppRole",
             vault_namespace="/admin/")
        assert config_service.get("vault_addr") == ADDR
        assert config_service.get("vault_auth_mode") == "approle"
        assert config_service.get("vault_namespace") == "admin"
        for kw, text in (({"vault_addr": "http://vault"}, "https://"),
                         ({"vault_auth_mode": "userpass"}, "token or approle"),
                         ({"vault_namespace": "a b"}, "namespace"),
                         ({"vault_token": "vault://secret/x#y",
                           "_secrets_touched": ["vault_token"]}, "vault:// reference")):
            _refuses(lambda: save(**kw), text, HTTPException)
        # The panel never returns a secret.
        data = setup_api.get_feature_config("vault", None)
        assert data["vault_token"] == "" and "vault_token" in data["_secrets_set"]
        assert "enabled" not in data          # the preview toggle owns the flag
    finally:
        setup_api._require_admin = orig
        _uninstall()


def test_vault_is_not_yet_a_place_to_write():
    from fastapi import HTTPException
    from web_dashboard.api import secrets as api
    orig = api._require_admin
    api._require_admin = lambda request: "tester"
    try:
        for call in (
            lambda: api.update_backend_config(api.BackendConfigPayload(backend="vault"), None),
            lambda: api.update_backend_config(api.BackendConfigPayload(
                backend="database", windows_admin_secret_backend="vault"), None),
            lambda: api.migrate_secrets(api.MigratePayload(target_backend="vault"), None),
        ):
            try:
                asyncio.run(call())
            except HTTPException as e:
                assert e.status_code == 400 and "read-only for now" in e.detail
            else:
                raise AssertionError("Vault was accepted as a write target")
        assert "vault" not in api._EXTERNAL_BACKENDS and "vault" in api._VALID_BACKENDS
        assert all(b["id"] != "vault" for b in asyncio.run(api.list_backends(None)))
    finally:
        api._require_admin = orig


def test_the_test_route_answers_400_then_502_then_200():
    from fastapi import HTTPException
    from web_dashboard.api import secrets as api
    orig = api._require_admin
    api._require_admin = lambda request: "tester"

    def status():
        try:
            return 200, asyncio.run(api.test_vault(None))["message"]
        except HTTPException as e:
            return e.status_code, e.detail

    v = _install()
    try:
        config_service.set("vault_enabled", "0")
        code, detail = status()
        assert code == 400 and "turned off" in detail
        config_service.set_many({"vault_enabled": "1", "vault_token": ""})
        code, detail = status()
        assert code == 400 and "the Vault token" in detail
        _install(v, vault_token="hvs.bad")
        code, detail = status()
        assert code == 502 and "invalid token" in detail
        _install(v)
        code, detail = status()
        assert code == 200 and "Signed in" in detail
    finally:
        api._require_admin = orig
        _uninstall()


def test_the_backend_is_wired_into_every_list_it_belongs_in():
    from web_dashboard.api import setup as setup_api
    from web_dashboard.services import feature_flags, secret_hygiene, secret_vault_service
    assert config_service._EXT_PREFIXES["vault://"] == "vault"
    assert secret_hygiene.BACKEND_PREFIXES["vault"] == "vault://"
    assert {"vault_token", "vault_approle_secret_id"} <= {k for k, _ in
                                                          secret_hygiene.SECRET_REGISTRY}
    for table, fn in ((sbs._TEST_FN, sbs.test_vault), (sbs._READ_FN, sbs.read_vault),
                      (sbs._DESCRIBE_FN, sbs.describe_vault)):
        assert table["vault"] is fn
    for table in ("_WRITE_FN", "_LIST_FN", "_DELETE_FN", "_UPDATE_FN"):
        assert "vault" not in getattr(sbs, table, {}), f"{table} has a vault writer"
    assert "vault" in secret_vault_service.BACKENDS
    assert "vault_enabled" in setup_api._PREVIEW_FLAGS
    assert setup_api._PREVIEW_FLAG_CONFIG["vault_enabled"] == "vault"
    assert "vault" in setup_api._CONFIG_ONLY_FEATURES
    assert setup_api._FEATURE_MODELS["vault"] is setup_api.VaultFeatureConfig
    assert "vault_enabled" in feature_flags.flags()
    assert "vault" in feature_flags.feature_map()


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
