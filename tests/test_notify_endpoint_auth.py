"""Endpoint-level behaviour of token authentication: storage, the API's validation, and
the send-time bearer. The pure token logic is in test_notify_auth.py; this file is about
what the DATABASE and the ROUTER do with it.

Properties pinned:
  * the client secret is stored encrypted and is never in the public shape
  * a toggle-only PATCH keeps the secret; changing the mode or turning auth off deletes it,
    so one provider's secret can never be sent to another
  * a PATCH that only flips the mode is refused unless the endpoint would then be complete,
    and "complete" is judged from what is sent, not from what the old mode stored
  * the token URL gets the webhook guard at save time (loopback is refused)
  * the token reaches post() as the bearer, and a sign-in failure is a NotifyError that
    names the right provider

Runs under pytest, or standalone:  python tests/test_notify_endpoint_auth.py
"""
import asyncio
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="notify-auth-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-notify-endpoint-auth")

from fastapi import HTTPException  # noqa: E402

from web_dashboard.api import notifications as api  # noqa: E402
from web_dashboard.database import SessionLocal, init_db  # noqa: E402
from web_dashboard.services import (notification_service as ns, notify_auth,  # noqa: E402
                                    notify_transports)

T = "11111111-2222-3333-4444-555555555555"
C = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
TOKEN_URL = "https://idp.example.com/oauth2/token"
_state = {}


class _User:
    username = "tester"
    is_effective_admin = True


def _db():
    if not _state:
        init_db()
        # No DNS in tests: every host resolves to a public address.
        from web_dashboard.services import outbound_url
        outbound_url._resolve = lambda host, port: (
            [(2, 1, 6, "", ("127.0.0.1" if host == "loopback.test" else "93.184.215.14", port))])
        _state["ok"] = True
    return SessionLocal()


def _entra(db, **over):
    kw = dict(name="e", url="https://prod-1.logic.azure.com/w", fmt="teams",
              auth_mode="entra", auth_tenant_id=T, auth_client_id=C,
              auth_client_secret="SECRET-ONE")
    kw.update(over)
    return ns.create_endpoint(db, **kw)


def _refused(fn, *a, **k):
    try:
        fn(*a, **k)
    except HTTPException as exc:
        return exc
    return None


def test_the_secret_is_encrypted_and_absent_from_the_public_shape():
    db = _db()
    ep = _entra(db)
    assert ep.auth_client_secret and "SECRET-ONE" not in ep.auth_client_secret
    pub = ns.endpoint_public(ep)
    assert pub["auth_mode"] == "entra" and pub["has_auth_client_secret"] is True
    assert "SECRET-ONE" not in repr(pub)
    assert pub["auth_tenant_id"] == T and pub["auth_client_id"] == C


def test_an_endpoint_without_auth_reads_as_none():
    db = _db()
    ep = ns.create_endpoint(db, name="plain", url="https://hooks.slack.com/x", fmt="slack")
    pub = ns.endpoint_public(ep)
    assert pub["auth_mode"] == "none" and pub["has_auth_client_secret"] is False
    assert asyncio.run(ns.endpoint_bearer(ep)) == ""


def test_each_mode_keeps_only_the_fields_it_uses():
    db = _db()
    e = _entra(db, auth_token_url="https://ignored.example/t", auth_audience="ignored")
    assert e.auth_token_url is None and e.auth_audience is None
    o = ns.create_endpoint(db, name="o", url="https://api.example.com/h", fmt="custom",
                           auth_mode="oauth2", auth_client_id="cid", auth_client_secret="S",
                           auth_token_url=TOKEN_URL, auth_audience="aud", auth_tenant_id=T)
    assert o.auth_tenant_id is None and o.auth_token_url == TOKEN_URL
    assert o.auth_audience == "aud"
    bad = ns.create_endpoint(db, name="b", url="https://x.example/h", auth_mode="kerberos",
                             auth_client_secret="S")
    assert bad.auth_mode is None and bad.auth_client_secret is None


def test_a_toggle_only_update_keeps_the_secret_and_a_new_one_replaces_it():
    db = _db()
    ep = _entra(db)
    before = ep.auth_client_secret
    ns.update_endpoint(db, ep.id, enabled=False)
    assert ns.get_endpoint(db, ep.id).auth_client_secret == before
    ns.update_endpoint(db, ep.id, auth_client_secret="   ")
    assert ns.get_endpoint(db, ep.id).auth_client_secret == before, "blank = keep"
    ns.update_endpoint(db, ep.id, auth_client_secret="SECRET-TWO", auth_client_id="new-id",
                       auth_tenant_id="contoso.onmicrosoft.com", auth_scope="https://x/.default")
    got = ns.get_endpoint(db, ep.id)
    assert got.auth_client_secret != before
    assert (got.auth_client_id, got.auth_tenant_id, got.auth_scope) == (
        "new-id", "contoso.onmicrosoft.com", "https://x/.default")


def test_oauth2_fields_update_in_place():
    db = _db()
    ep = ns.create_endpoint(db, name="o2", url="https://api.example.com/h", fmt="custom",
                            auth_mode="oauth2", auth_client_id="c", auth_client_secret="S",
                            auth_token_url=TOKEN_URL)
    ns.update_endpoint(db, ep.id, auth_token_url="https://idp2.example.com/t",
                       auth_audience="aud2", auth_tenant_id="must-be-ignored")
    got = ns.get_endpoint(db, ep.id)
    assert got.auth_token_url == "https://idp2.example.com/t" and got.auth_audience == "aud2"
    assert got.auth_tenant_id is None


def test_changing_or_clearing_the_mode_deletes_the_secret():
    db = _db()
    ep = _entra(db)
    ns.update_endpoint(db, ep.id, auth_mode="oauth2")
    got = ns.get_endpoint(db, ep.id)
    assert got.auth_mode == "oauth2" and got.auth_client_secret is None
    assert got.auth_tenant_id is None and got.auth_client_id is None
    ns.update_endpoint(db, ep.id, auth_mode="none")
    got = ns.get_endpoint(db, ep.id)
    assert got.auth_mode is None and got.auth_token_url is None


def test_the_bearer_is_the_minted_token_and_is_passed_the_right_arguments():
    db = _db()
    ep = ns.create_endpoint(db, name="o3", url="https://api.example.com/h", fmt="custom",
                            auth_mode="oauth2", auth_client_id="cid", auth_client_secret="SEC",
                            auth_token_url=TOKEN_URL, auth_audience="aud")
    seen = []
    real = notify_auth._fetch_oauth2
    notify_auth.clear_cache()
    notify_auth._fetch_oauth2 = lambda *a: (seen.append(a) or {"access_token": "TOK"})
    try:
        assert asyncio.run(ns.endpoint_bearer(ep)) == "TOK"
    finally:
        notify_auth._fetch_oauth2 = real
        notify_auth.clear_cache()
    assert seen == [(TOKEN_URL, "cid", "SEC", "", "aud")], seen


def test_an_entra_failure_is_a_notify_error_that_says_entra():
    db = _db()
    ep = _entra(db)
    real = notify_auth._fetch
    notify_auth.clear_cache()
    notify_auth._fetch = lambda *a: {"error": "invalid_client",
                                     "error_description": "AADSTS7000222: expired"}
    try:
        asyncio.run(ns.endpoint_bearer(ep))
    except notify_transports.NotifyError as exc:
        assert str(exc).startswith("Entra sign-in failed:") and "AADSTS7000222" in str(exc)
    else:
        raise AssertionError("expected NotifyError")
    finally:
        notify_auth._fetch = real
        notify_auth.clear_cache()


def test_an_oauth2_failure_says_token_server_and_a_missing_secret_is_refused():
    db = _db()
    ep = ns.create_endpoint(db, name="o4", url="https://api.example.com/h", fmt="custom",
                            auth_mode="oauth2", auth_client_id="cid",
                            auth_token_url=TOKEN_URL)          # no secret stored
    notify_auth.clear_cache()
    try:
        asyncio.run(ns.endpoint_bearer(ep))
    except notify_transports.NotifyError as exc:
        assert str(exc).startswith("Token server sign-in failed:")
        assert "No client secret is stored" in str(exc) and "Entra" not in str(exc)
    else:
        raise AssertionError("expected NotifyError")


# ── the router's validation ──────────────────────────────────────────────────

def test_create_validation_rejects_each_incomplete_setup():
    v = api._validate_auth
    assert _refused(v, "none", "", "", "", has_secret=False) is None
    assert _refused(v, "entra", T, C, "", has_secret=True) is None
    assert _refused(v, "oauth2", "", "cid", "", has_secret=True, token_url=TOKEN_URL) is None
    assert "Unknown auth mode" in _refused(v, "kerberos", T, C, "", has_secret=True).detail
    assert "tenant" in _refused(v, "entra", "a/b", C, "", has_secret=True).detail.lower()
    assert "secret" in _refused(v, "entra", T, C, "", has_secret=False).detail.lower()
    assert "https://" in _refused(v, "oauth2", "", "cid", "", has_secret=True,
                                  token_url="http://idp.example.com/t").detail
    assert "secret" in _refused(v, "oauth2", "", "cid", "", has_secret=False,
                                token_url=TOKEN_URL).detail.lower()


def test_the_token_url_is_refused_when_it_points_at_loopback():
    _db()
    exc = _refused(api._validate_auth, "oauth2", "", "cid", "", has_secret=True,
                   token_url="https://loopback.test/token")
    assert exc is not None and exc.status_code == 400
    assert "Token URL refused" in exc.detail and "loopback" in exc.detail


def _patch(db, ep_id, **fields):
    return api.patch_endpoint(ep_id, api.EndpointPatch(**fields), db, _User())


def test_a_patch_that_only_flips_to_oauth2_is_refused_and_leaves_the_row_alone():
    db = _db()
    ep = _entra(db)
    exc = _refused(_patch, db, ep.id, auth_mode="oauth2")
    assert exc is not None and exc.status_code == 400
    kept = ns.get_endpoint(db, ep.id)
    assert kept.auth_mode == "entra" and kept.auth_client_secret, "a refusal changes nothing"


def test_a_patch_that_completes_a_mode_change_is_accepted():
    db = _db()
    ep = _entra(db)
    out = _patch(db, ep.id, auth_mode="oauth2", auth_client_id="cid",
                 auth_client_secret="NEWSEC", auth_token_url=TOKEN_URL)
    assert out["auth_mode"] == "oauth2" and out["auth_token_url"] == TOKEN_URL
    assert out["has_auth_client_secret"] is True and "NEWSEC" not in repr(out)


def test_a_patch_of_one_auth_field_is_judged_against_the_stored_rest():
    db = _db()
    ep = _entra(db)
    out = _patch(db, ep.id, auth_scope="https://x.example/.default")   # secret is stored
    assert out["auth_scope"] == "https://x.example/.default"
    exc = _refused(_patch, db, ep.id, auth_tenant_id="not/a/tenant")
    assert exc is not None and "tenant" in exc.detail.lower()


def test_a_patch_to_a_missing_endpoint_is_a_404():
    db = _db()
    exc = _refused(_patch, db, "no-such-id", auth_scope="https://x/.default")
    assert exc is not None and exc.status_code == 404


def test_turning_auth_off_by_patch_needs_nothing_else():
    db = _db()
    ep = _entra(db)
    out = _patch(db, ep.id, auth_mode="none")
    assert out["auth_mode"] == "none" and out["has_auth_client_secret"] is False


def test_the_listing_advertises_the_modes_and_the_default_scope():
    db = _db()
    out = api.list_endpoints(db, _User())
    assert out["auth_modes"] == ["none", "entra", "oauth2"]
    assert out["default_auth_scope"] == notify_auth.DEFAULT_SCOPE


def test_create_endpoint_through_the_router_stores_and_hides_the_secret():
    db = _db()
    body = api.EndpointCreate(name="via-api", url="https://prod-2.logic.azure.com/w",
                              fmt="teams", auth_mode="entra", auth_tenant_id=T,
                              auth_client_id=C, auth_client_secret="API-SECRET")
    out = api.create_endpoint(body, db, _User())
    assert out["auth_mode"] == "entra" and "API-SECRET" not in repr(out)
    exc = _refused(api.create_endpoint,
                   api.EndpointCreate(name="x", url="https://p.logic.azure.com/w",
                                      auth_mode="entra", auth_tenant_id=T, auth_client_id=C),
                   db, _User())
    assert exc is not None and exc.status_code == 400, "no secret = refused at save time"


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
