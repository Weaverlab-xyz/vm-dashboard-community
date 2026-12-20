"""HashiCorp Vault's keyless sign-in: the dashboard's SPIFFE identity (preview).

With ``vault_auth_mode=jwt`` the dashboard stores nothing. It logs in to Vault's JWT auth
method with ``vault.jwt``, the JWT-SVID dashboard_identity keeps for the Vault audience.
These run against httpx.MockTransport, with a token file written by the test. What they pin:

- the login is ``POST auth/<mount>/login`` with ``{"role", "jwt"}`` and no Vault token, and
  the file is re-read at every login, never cached;
- a missing file, a token for another audience, a missing role and the identity being off
  are each refused before Vault is called, naming the fix;
- Vault's refusal names the role's bound subject and audience;
- the Vault token is cached until its lease ends, and a 403 logs in once more;
- the audience is ``vault_jwt_audience``, else the Vault address;
- on jwt sign-in the Vault token and AppRole secret ID are no longer blocked from a
  migration into Vault, since nothing reads them;
- the settings panel accepts the mode and checks the mount and the audience.

Run: python tests/test_vault_jwt.py   (or under pytest)
"""
import base64
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="vault-jwt-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-vault-jwt-tests")
os.environ["SPIFFE_TOKEN_DIR"] = tempfile.mkdtemp(prefix="vault-jwt-tokens-")

import httpx  # noqa: E402

from web_dashboard.database import Base, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import vault_service as vs  # noqa: E402

Base.metadata.create_all(bind=engine)

ADDR = "https://vault.example.com:8200"
SUB = "spiffe://example.org/dashboard"


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _svid(aud=ADDR, sub=SUB, n=1) -> str:
    """An unsigned stand-in for the JWT-SVID. Vault verifies the signature; the mock below
    checks the claims, which is all the dashboard itself ever reads."""
    return f"{_b64({'alg': 'ES256'})}.{_b64({'sub': sub, 'aud': [aud], 'n': n})}.c2ln"


def _write_svid(token: str) -> str:
    path = os.path.join(os.environ["SPIFFE_TOKEN_DIR"], "vault.jwt")
    with open(path, "w", encoding="ascii") as fh:
        fh.write(token + "\n")
    return path


class _Vault:
    """A Vault whose JWT role ``dashboard`` binds ``SUB`` and ``audience``."""

    def __init__(self, audience=ADDR):
        self.audience = audience
        self.calls = []
        self.logins = []
        self.revoked = set()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path[4:]
        if path.endswith("/login"):
            assert "X-Vault-Token" not in req.headers
            body = json.loads(req.content)
            if path != "auth/jwt/login" or body.get("role") != "dashboard":
                return httpx.Response(400, json={"errors": ['role "x" could not be found']})
            claims = json.loads(base64.urlsafe_b64decode(
                body["jwt"].split(".")[1] + "=="))
            if self.audience not in claims["aud"]:
                return httpx.Response(400, json={"errors": ["error validating token: "
                                                            "invalid audience (aud) claim"]})
            if claims["sub"] != SUB:
                return httpx.Response(400, json={"errors": ["error validating claims: "
                                                            "claim \"sub\" does not match"]})
            self.logins.append(claims)
            return httpx.Response(200, json={"auth": {
                "client_token": f"hvs.jwt-{len(self.logins)}", "lease_duration": 3600,
                "policies": ["default", "dashboard-read"]}})
        tok = req.headers.get("X-Vault-Token", "")
        if not tok.startswith("hvs.jwt-") or tok in self.revoked:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path == "auth/token/lookup-self":
            return httpx.Response(200, json={"data": {"policies": ["default", "dashboard-read"],
                                                      "ttl": 3540}})
        if path.startswith("sys/internal/ui/mounts/"):
            return httpx.Response(200, json={"data": {"path": "secret/", "type": "kv",
                                                      "options": {"version": "2"}}})
        if path == "secret/data/dashboard/db":
            return httpx.Response(200, json={"data": {"data": {"password": "s3cr3t"},
                                                      "metadata": {"version": 1}}})
        raise AssertionError(f"the dashboard called {path}")


def _install(v=None, **cfg):
    v = v or _Vault()
    vs.transport = httpx.MockTransport(v)
    base = {"vault_enabled": "1", "vault_addr": ADDR, "vault_auth_mode": "jwt",
            "vault_token": "", "vault_namespace": "", "vault_ca_cert": "",
            "vault_approle_secret_id": "", "vault_jwt_mount": "jwt",
            "vault_jwt_role": "dashboard", "vault_jwt_audience": "",
            "dashboard_spiffe_identity_enabled": "1", "dashboard_spiffe_aud_vault": "1"}
    base.update(cfg)
    config_service.set_many(base)
    vs.reset()
    return v


def _uninstall():
    vs.transport = None
    config_service.set_many({"vault_enabled": "0", "vault_auth_mode": "token",
                             "dashboard_spiffe_identity_enabled": "0",
                             "dashboard_spiffe_aud_vault": "0"})
    try:
        os.unlink(os.path.join(os.environ["SPIFFE_TOKEN_DIR"], "vault.jwt"))
    except FileNotFoundError:
        pass
    vs.reset()


def _refuses(fn, text, exc=vs.VaultError):
    try:
        fn()
    except exc as e:
        assert text in str(e), f"{text!r} not in {e!s}"
        return str(e)
    raise AssertionError(f"expected a refusal mentioning {text!r}")


# ── signing in ────────────────────────────────────────────────────────────────

def test_the_svid_signs_in_and_reads():
    v = _install()
    _write_svid(_svid())
    try:
        assert vs.read("secret/dashboard/db#password") == "s3cr3t"
        login = next(c for c in v.calls if c.url.path == "/v1/auth/jwt/login")
        body = json.loads(login.content)
        assert body["role"] == "dashboard" and body["jwt"] == _svid()
        assert v.calls[-1].headers["X-Vault-Token"] == "hvs.jwt-1"
        vs.read("secret/dashboard/db#password")
        assert len(v.logins) == 1                     # the Vault token is kept
        out = vs.test_connection()
        assert "the dashboard's SPIFFE identity" in out["message"]
        assert vs.configured() and vs.missing_settings() == []
    finally:
        _uninstall()


def test_a_403_signs_in_again_with_the_file_as_it_is_now():
    v = _install()
    _write_svid(_svid(n=1))
    try:
        vs.read("secret/dashboard/db#password")
        _write_svid(_svid(n=2))                       # dashboard_identity re-minted it
        v.revoked.add("hvs.jwt-1")
        assert vs.read("secret/dashboard/db#password") == "s3cr3t"
        assert [c["n"] for c in v.logins] == [1, 2]
    finally:
        _uninstall()


def test_the_audience_is_the_setting_else_the_address():
    _install()
    try:
        assert vs.jwt_audience() == ADDR
        config_service.set("vault_jwt_audience", "vault-prod")
        assert vs.jwt_audience() == "vault-prod"
    finally:
        _uninstall()
    v = _install(_Vault(audience="vault-prod"), vault_jwt_audience="vault-prod")
    _write_svid(_svid(aud="vault-prod"))
    try:
        assert vs.read("secret/dashboard/db#password") == "s3cr3t"
        assert v.logins[0]["aud"] == ["vault-prod"]
    finally:
        _uninstall()


def test_refusals_before_vault_is_called_name_the_fix():
    v = _install()
    try:
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "no SPIFFE token at")
        _write_svid(_svid(aud="https://old.example.com"))
        msg = _refuses(lambda: vs.read("secret/dashboard/db#password"),
                       "was minted for ['https://old.example.com']")
        assert "re-minted within a minute" in msg
        _write_svid("not a jwt")
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "no SPIFFE token at")
        _write_svid(_svid())
        config_service.set("vault_jwt_role", "")
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "needs the name of the")
        assert "the JWT role" in vs.missing_settings()
        config_service.set_many({"vault_jwt_role": "dashboard",
                                 "dashboard_spiffe_aud_vault": "0"})
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "tick the Vault audience")
        assert any("SPIFFE identity" in m for m in vs.missing_settings())
        config_service.set_many({"dashboard_spiffe_aud_vault": "1",
                                 "vault_jwt_mount": "a/../b"})
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "The JWT mount may hold")
        assert not any(c.url.path.endswith("/login") for c in v.calls)
    finally:
        _uninstall()


def test_vaults_refusal_names_the_role_bindings():
    _install()
    _write_svid(_svid(sub="spiffe://example.org/agent/x"))
    try:
        msg = _refuses(lambda: vs.read("secret/dashboard/db#password"),
                       "the JWT sign-in was refused (HTTP 400)")
        assert "bound_subject is 'spiffe://example.org/agent/x'" in msg
        assert f"bound_audiences holds '{ADDR}'" in msg and 'claim "sub" does not match' in msg
        config_service.set("vault_jwt_role", "x")
        vs.reset()
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "could not be found")
    finally:
        _uninstall()


def test_other_login_failures():
    _install()
    _write_svid(_svid())
    try:
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(503, json={"errors": []}))
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "sealed")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(200, json={"auth": {}}))
        _refuses(lambda: vs.read("secret/dashboard/db#password"), "JWT sign-in returned no token")
    finally:
        _uninstall()


# ── the API edges ─────────────────────────────────────────────────────────────

def test_on_jwt_the_sign_in_secrets_may_migrate_into_vault():
    from web_dashboard.api import secrets as api
    _install(vault_auth_mode="token")
    try:
        assert api._bootstrap_blocked("vault") == {"vault_token", "vault_approle_secret_id"}
        config_service.set("vault_auth_mode", "approle")
        assert api._bootstrap_blocked("vault") == {"vault_token", "vault_approle_secret_id"}
        config_service.set("vault_auth_mode", "jwt")
        assert api._bootstrap_blocked("vault") == frozenset()
    finally:
        _uninstall()


def test_the_settings_panel_accepts_jwt_and_checks_its_fields():
    from fastapi import HTTPException
    from web_dashboard.api import setup as setup_api
    orig = setup_api._require_admin
    setup_api._require_admin = lambda request: "tester"
    _install()
    try:
        save = lambda **kw: setup_api.patch_feature_config("vault", dict(kw), None)  # noqa: E731
        save(vault_auth_mode="JWT", vault_jwt_mount="/jwt-spiffe/", vault_jwt_role="dash",
             vault_jwt_audience=" vault-prod ", vault_approle_mount="approle/")
        assert config_service.get("vault_auth_mode") == "jwt"
        assert config_service.get("vault_jwt_mount") == "jwt-spiffe"
        assert config_service.get("vault_approle_mount") == "approle"
        assert config_service.get("vault_jwt_audience") == "vault-prod"
        for kw, text in (({"vault_auth_mode": "oidc"}, "token, approle or jwt"),
                         ({"vault_jwt_mount": "a b"}, "JWT mount"),
                         ({"vault_approle_mount": "a/../b"}, "AppRole mount"),
                         ({"vault_jwt_audience": "two words"}, "no spaces")):
            _refuses(lambda: save(**kw), text, HTTPException)
        save(vault_jwt_mount="")
        assert setup_api.get_feature_config("vault", None)["vault_jwt_mount"] == "jwt"
    finally:
        setup_api._require_admin = orig
        _uninstall()


def test_the_vault_audience_is_a_spiffe_panel_setting():
    from web_dashboard.api import setup as setup_api
    from web_dashboard.services import dashboard_identity
    assert dashboard_identity.AUD_VAULT == "dashboard_spiffe_aud_vault"
    assert "vault" in dashboard_identity.TOKEN_NAMES
    assert vs.JWT_TOKEN_NAME == "vault.jwt"
    assert any("dashboard_spiffe_aud_vault" in m.model_fields
               for m in setup_api._FEATURE_MODELS.values())
    assert vs.jwt_token_path() == os.path.join(os.environ["SPIFFE_TOKEN_DIR"], "vault.jwt")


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
