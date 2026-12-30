"""HashiCorp Vault as the issuer of the dashboard's AWS and Azure leases (preview).

workload_credential_lease keeps one shared lease per cloud and purpose. With
``vault_<cloud>_dynamic_enabled`` the lease is issued by Vault's AWS or Azure secrets engine
(``vault_service.issue``) instead of BeyondTrust Workload Credentials. The mock below answers
in the shape Vault documents for ``<mount>/creds/<role>`` and ``sys/leases/revoke``; no cloud
account is involved. What these pin:

- the issue goes to ``<mount>/creds/<role>`` after checking that the mount is that cloud's
  engine, and the result has the shape the lease store and its consumers already read;
- an AWS credential without a session token (an ``iam_user`` role) is revoked at once and
  refused; an Azure credential takes the tenant from the dashboard's Azure settings;
- the lease id is stored as ``vault:<id>``, and replacing a lease revokes the old one at the
  issuer that issued it, even after the cloud has switched issuer;
- a cloud has one issuer: Workload Credentials wins at run time, and the Vault panel
  refuses to take a cloud Workload Credentials already serves;
- the read-only role, the missing-role message and the credential-sources route.

Run: python tests/test_vault_dynamic.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="vault-dyn-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-vault-dynamic-tests")

import httpx  # noqa: E402

from web_dashboard.database import Base, SessionLocal, WorkloadCredentialLease, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import vault_service as vs  # noqa: E402
from web_dashboard.services import workload_credential_lease as leases  # noqa: E402

Base.metadata.create_all(bind=engine)

# No sign-in check against the real Entra for the fake Azure passwords issued here.
leases._azure_sign_in_error = lambda *_a: ""

ADDR = "https://vault.example.com:8200"
TOKEN = "hvs.dashboard-token"
_ENGINES = {"aws": "aws", "azure": "azure", "cloud/aws2": "aws", "secret": "kv"}


class _Vault:
    """AWS and Azure engines. ``iam_user`` roles return no session token; ``revoked`` keeps
    the lease ids sys/leases/revoke was sent; ``deny`` holds paths the policy refuses."""

    def __init__(self):
        self.calls = []
        self.issued = 0
        self.revoked = []
        self.deny = set()
        self.fail = set()       # issue paths that answer 503, after the mount check
        self.deny_mounts = set()  # paths whose mount lookup the policy refuses

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path[4:]
        assert req.headers.get("X-Vault-Token") == TOKEN
        if path.startswith("sys/internal/ui/mounts/"):
            full = path[len("sys/internal/ui/mounts/"):]
            if full in self.deny_mounts:
                return httpx.Response(403, json={"errors": ["permission denied"]})
            for mount in sorted(_ENGINES, key=len, reverse=True):
                if full.startswith(mount + "/"):
                    return httpx.Response(200, json={"data": {"path": mount + "/",
                                                              "type": _ENGINES[mount]}})
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path == "sys/leases/revoke":
            assert req.method == "PUT"
            if "sys/leases/revoke" in self.deny:
                return httpx.Response(403, json={"errors": ["permission denied"]})
            self.revoked.append(json.loads(req.content)["lease_id"])
            return httpx.Response(204)
        if path in self.deny:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path in self.fail:
            return httpx.Response(503, json={"errors": ["Vault is sealed"]})
        mount, _, role = path.partition("/creds/")
        assert req.method == "GET" and role, path
        self.issued += 1
        lease = f"{mount}/creds/{role}/lease-{self.issued}"
        if _ENGINES.get(mount) == "aws":
            data = {"access_key": f"ASIAFAKE{self.issued}", "secret_key": "fake-secret",
                    "security_token": None if role == "iam" else f"fake-session-{self.issued}"}
        else:
            data = {"client_id": f"fake-client-{self.issued}", "client_secret": "fake-pw"}
        return httpx.Response(200, json={"lease_id": lease, "lease_duration": 3600,
                                         "renewable": False, "data": data})


_KEYS = {"vault_enabled": "1", "vault_addr": ADDR, "vault_auth_mode": "token",
         "vault_token": TOKEN, "vault_namespace": "", "vault_ca_cert": "",
         "vault_aws_dynamic_enabled": "1", "vault_aws_mount": "aws",
         "vault_aws_role": "dashboard-sts", "vault_aws_readonly_role": "",
         "vault_azure_dynamic_enabled": "0", "vault_azure_mount": "azure",
         "vault_azure_role": "", "vault_azure_readonly_role": "",
         "workload_credentials_enabled": "0", "wlc_aws_enabled": "0", "wlc_azure_enabled": "0",
         "wlc_aws_secret_name": "", "wlc_aws_everyday_source": "",
         "wlc_azure_everyday_source": "", "azure_tenant_id": "", "azure_subscription_id": ""}


def _install(**cfg):
    v = _Vault()
    vs.transport = httpx.MockTransport(v)
    config_service.set_many(dict(_KEYS, **cfg))
    vs.reset()
    _clear_rows()
    return v


def _clear_rows():
    leases.invalidate()
    db = SessionLocal()
    try:
        db.query(WorkloadCredentialLease).delete()
        db.commit()
    finally:
        db.close()


def _uninstall():
    vs.transport = None
    config_service.set_many({"vault_enabled": "0", "vault_aws_dynamic_enabled": "0",
                             "vault_azure_dynamic_enabled": "0"})
    vs.reset()
    _clear_rows()


def _row(cloud, purpose="provision"):
    db = SessionLocal()
    try:
        return db.query(WorkloadCredentialLease).filter_by(cloud=cloud, purpose=purpose).first()
    finally:
        db.close()


def _refuses(fn, text, exc=vs.VaultError):
    try:
        fn()
    except exc as e:
        assert text in str(e), f"{text!r} not in {e!s}"
        return str(e)
    raise AssertionError(f"expected a refusal mentioning {text!r}")


# ── issuing ───────────────────────────────────────────────────────────────────

def test_an_aws_lease_comes_from_the_vault_role_and_is_kept():
    v = _install()
    try:
        assert leases.issuer_for("aws") == leases.ISSUER_VAULT
        assert leases.dynamic_enabled("aws") and leases.source_for("aws") == "dynamic"
        values = leases.credentials("aws")
        assert values == {"access_key_id": "ASIAFAKE1", "secret_access_key": "fake-secret",
                          "session_token": "fake-session-1"}
        paths = [c.url.path for c in v.calls]
        assert paths == ["/v1/sys/internal/ui/mounts/aws/creds/dashboard-sts",
                         "/v1/aws/creds/dashboard-sts"]
        row = _row("aws")
        assert row.lease_id == "vault:aws/creds/dashboard-sts/lease-1"
        left = (row.expires_at - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds()
        assert 3500 < left <= 3600
        # Served from the store, not issued again.
        leases.invalidate()
        assert leases.credentials("aws")["access_key_id"] == "ASIAFAKE1" and v.issued == 1
        # A forced refresh issues once more and revokes the lease it replaced.
        assert leases.refresh("aws", force=True)
        assert v.issued == 2 and v.revoked == ["aws/creds/dashboard-sts/lease-1"]
        st = leases.status("aws")
        assert st["issuer"] == "vault" and st["secret_name"] == "dashboard-sts"
    finally:
        _uninstall()


def test_an_azure_lease_takes_the_dashboards_tenant():
    v = _install(vault_aws_dynamic_enabled="0", vault_azure_dynamic_enabled="1",
                 vault_azure_role="dashboard-sp")
    try:
        _refuses(lambda: vs.issue("azure", "dashboard-sp"), "Set the tenant ID")
        assert v.issued == 0
        config_service.set("azure_tenant_id", "fake-tenant")
        values = leases.credentials("azure")
        assert values == {"client_id": "fake-client-1", "client_secret": "fake-pw",
                          "tenant_id": "fake-tenant", "key_id": ""}
        _refuses(lambda: leases.azure_credentials(), "set to use HashiCorp Vault, but "
                 "azure_subscription_id", leases.LeaseUnavailable)
        config_service.set("azure_subscription_id", "fake-sub")
        assert leases.azure_credentials()["client_id"] == "fake-client-1"
    finally:
        _uninstall()


def test_an_iam_user_role_is_revoked_and_refused():
    v = _install(vault_aws_role="iam")
    try:
        msg = _refuses(lambda: vs.issue("aws", "iam"), "no session token")
        assert "iam_user role" in msg and "has been revoked" in msg
        assert v.revoked == ["aws/creds/iam/lease-1"]
        try:
            leases.credentials("aws")
        except leases.LeaseUnavailable as exc:
            assert "Vault role iam" in str(exc)
        else:
            raise AssertionError("an iam_user role produced a lease")
        assert _row("aws").cooldown_until is not None       # backed off like any failure
        # The revoke itself refused: still refused, and the refusal still says why.
        before = list(v.revoked)
        v.deny.add("sys/leases/revoke")
        _refuses(lambda: vs.issue("aws", "iam"), "iam_user role")
        assert v.revoked == before
    finally:
        _uninstall()


def test_the_mount_must_be_that_clouds_engine():
    v = _install(vault_aws_mount="secret")
    try:
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "is a kv engine, not Vault's AWS")
        config_service.set("vault_aws_mount", "cloud/aws2")
        assert vs.issue("aws", "dashboard-sts")["lease_id"].startswith("vault:cloud/aws2/")
        config_service.set("vault_aws_mount", "a/../b")
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "AWS mount may hold only")
        assert v.issued == 1
    finally:
        _uninstall()


def test_refusals_name_the_capability():
    v = _install()
    try:
        v.deny.add("aws/creds/dashboard-sts")
        msg = _refuses(lambda: vs.issue("aws", "dashboard-sts"),
                       "needs read on aws/creds/dashboard-sts")
        assert msg.startswith("HashiCorp Vault: issuing a credential")   # past the mount check
        v.deny.clear()
        v.fail.add("aws/creds/dashboard-sts")
        _refuses(lambda: vs.issue("aws", "dashboard-sts"),
                 "Issuing a credential from aws/creds/dashboard-sts failed")
        v.fail.clear()
        v.deny_mounts.add("aws/creds/dashboard-sts")
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "finding the mount for")
        v.deny = {"sys/leases/revoke"}
        _refuses(lambda: vs.revoke_lease("vault:x"), "update on sys/leases/revoke")
        _refuses(lambda: vs.revoke_lease("lease-from-wlc"), "not a Vault lease")
        _refuses(lambda: vs.revoke_lease("vault:"), "not a Vault lease")
        _refuses(lambda: vs.issue("gcp", "x"), "AWS and Azure only")
        _refuses(lambda: vs.issue("aws", "bad role"), "Set the Vault AWS role")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(
            200, json={"data": {"type": "aws"}}) if "/ui/mounts/" in r.url.path
            else httpx.Response(200, json={"lease_id": "l", "data": {"access_key": "a",
                                                                     "security_token": "t"}}))
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "missing secret_access_key")
        vs.transport = httpx.MockTransport(lambda r: httpx.Response(500, json={"errors": []}))
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "HTTP 500")
        _refuses(lambda: vs.revoke_lease("vault:x"), "HTTP 500")
        config_service.set("vault_enabled", "0")
        _refuses(lambda: vs.issue("aws", "dashboard-sts"), "turned off")
    finally:
        _uninstall()


# ── one issuer per cloud ─────────────────────────────────────────────────────

def test_workload_credentials_wins_and_old_leases_go_back_to_their_issuer():
    from web_dashboard.services import workload_credentials_service as wlc
    v = _install()
    sent = []
    orig_generate, orig_revoke = wlc.generate, wlc.revoke_lease
    wlc.generate = lambda name, folder="": {
        "values": {"access_key_id": "ASIAWLC", "secret_access_key": "s", "session_token": "t"},
        "lease_id": "wlc-lease-1", "expires_at": vs.datetime(2099, 1, 1)}
    wlc.revoke_lease = sent.append
    try:
        leases.credentials("aws")                           # a Vault lease in the row
        config_service.set_many({"workload_credentials_enabled": "1", "wlc_aws_enabled": "1",
                                 "wlc_aws_secret_name": "dash-aws"})
        leases.invalidate()
        assert leases.issuer_for("aws") == leases.ISSUER_WLC
        assert leases.dynamic_name_for("aws", "provision") == "dash-aws"
        assert leases.refresh("aws", force=True)
        # The Vault lease it replaced is revoked at Vault, not sent to Workload Credentials.
        assert v.revoked == ["aws/creds/dashboard-sts/lease-1"] and sent == []
        assert leases.refresh("aws", force=True)
        assert sent == ["wlc-lease-1"]
    finally:
        wlc.generate, wlc.revoke_lease = orig_generate, orig_revoke
        _uninstall()


def test_the_vault_panel_refuses_a_cloud_workload_credentials_serves():
    from fastapi import HTTPException
    from web_dashboard.api import setup as setup_api
    orig = setup_api._require_admin
    setup_api._require_admin = lambda request: "tester"
    _install(vault_aws_dynamic_enabled="0")
    try:
        save = lambda **kw: setup_api.patch_feature_config("vault", dict(kw), None)  # noqa: E731
        save(vault_aws_dynamic_enabled=True, vault_aws_role=" dashboard-sts ",
             vault_aws_mount="/aws/")
        assert config_service.get("vault_aws_role") == "dashboard-sts"
        assert config_service.get("vault_aws_mount") == "aws"
        config_service.set_many({"workload_credentials_enabled": "1", "wlc_azure_enabled": "1"})
        _refuses(lambda: save(vault_azure_dynamic_enabled=True), "one issuer", HTTPException)
        _refuses(lambda: save(vault_azure_role="bad/role"), "role name", HTTPException)
        _refuses(lambda: save(vault_azure_mount="a b"), "Azure mount", HTTPException)
    finally:
        setup_api._require_admin = orig
        _uninstall()


# ── purposes and surfaces ────────────────────────────────────────────────────

def test_a_readonly_role_gives_everyday_calls_their_own_lease():
    v = _install(vault_aws_readonly_role="dashboard-ro")
    try:
        assert leases.has_distinct_readonly("aws")
        assert leases.purposes_for("aws") == ("provision", "readonly")
        assert leases.warm_purposes_for("aws") == ("readonly",)
        assert leases.folder_for("aws") == ""
        leases.credentials("aws")                               # everyday: readonly
        with leases.provisioning():
            leases.credentials("aws")
        assert [c.url.path for c in v.calls if "/creds/" in c.url.path
                and "/ui/" not in c.url.path] == ["/v1/aws/creds/dashboard-ro",
                                                   "/v1/aws/creds/dashboard-sts"]
    finally:
        _uninstall()


def test_a_missing_role_is_named():
    _install(vault_aws_role="")
    try:
        assert leases.purposes_for("aws") == ()
        try:
            leases.credentials("aws")
        except leases.LeaseUnavailable as exc:
            assert "vault_aws_role" in str(exc)
        else:
            raise AssertionError("no role still produced a lease")
        from web_dashboard.api import secrets as api
        orig = api._require_admin
        api._require_admin = lambda request: "tester"
        try:
            out = asyncio.run(api.get_credential_sources(None))
        finally:
            api._require_admin = orig
        aws = next(c for c in out["clouds"] if c["cloud"] == "aws")
        assert aws["issuer"] == "vault" and "vault_aws_role" in aws["problem"]
    finally:
        _uninstall()


def test_off_means_no_vault_issuer():
    _install(vault_enabled="0")
    try:
        assert leases.issuer_for("aws") == "" and not leases.dynamic_enabled("aws")
        assert leases.credentials("aws") is None
        assert leases.issuer_for("gcp") == ""
    finally:
        _uninstall()


def _wait_while_another_process_mints(cloud, published_after):
    """Hold the claim elsewhere and publish after ``published_after`` simulated seconds."""
    _clear_rows()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    db = SessionLocal()
    try:
        db.add(WorkloadCredentialLease(cloud=cloud, purpose="provision",
                                       claim_owner="other", claim_until=now + timedelta(seconds=60)))
        db.commit()
    finally:
        db.close()
    clock = [0.0]

    class _Clock:
        @staticmethod
        def monotonic():
            return clock[0]

        @staticmethod
        def sleep(_seconds):
            clock[0] += 1.0
            if clock[0] == published_after:
                leases._record_success(cloud, "provision", {
                    "values": {"client_id": "theirs"}, "lease_id": "L",
                    "expires_at": now + timedelta(hours=1)})

    real, leases.time = leases.time, _Clock
    try:
        return leases._wait_for_winner(cloud, "provision")[0]
    finally:
        leases.time = real
        _clear_rows()


def test_an_azure_waiter_outlasts_the_winners_wait_on_entra():
    assert _wait_while_another_process_mints("azure", 20) == {"client_id": "theirs"}
    assert _wait_while_another_process_mints("aws", 20) is None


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
