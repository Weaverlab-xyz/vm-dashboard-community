"""The POV's EPM for Linux product: a tenant of kind ``epml``, read per POV, never the install's.

Pins: ``target_from_tenant`` is PAT-only and refuses a tenant missing its site or token; a
Target call never reads the install's settings and its refusals name the tenant, not
Settings; the verifier makes the same read the Endpoint tab does; the route drops the
pre-signed download link; the card walks out of scope -> needs wiring -> ready.

Runs under pytest, or standalone:
    python tests/test_pov_epml.py
"""
import asyncio
import os
import sys
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-epml")


def _tenant(site="abc-123", secret="PAT_tenant", base="", name="Acme"):
    return SimpleNamespace(
        name=name, secret=secret, api_base=base, kind="epml",
        option=lambda k, _site=site: _site if k == "site_id" else "")


def test_target_is_pat_only_and_addressed_by_site():
    from web_dashboard.services import epml_service as svc
    t = svc.target_from_tenant(_tenant())
    assert t.base == "https://api.beyondtrust.io/site/abc-123/epm/linux"
    assert t.headers == {"Authorization": "Bearer PAT_tenant"}
    assert "PAT_tenant" not in repr(t)


def test_a_tenant_missing_its_site_or_token_is_refused_in_words():
    from web_dashboard.services import epml_service as svc
    for bad, word in ((_tenant(site=""), "site ID"), (_tenant(secret=""), "Personal Access Token")):
        try:
            svc.target_from_tenant(bad)
        except svc.EpmlError as exc:
            assert word in str(exc)
        else:
            raise AssertionError("expected a refusal")


def _run_with(handler, coro_fn):
    import httpx
    from web_dashboard.services import epml_service as svc
    orig = svc.httpx.AsyncClient
    svc.httpx.AsyncClient = lambda **kw: orig(**{**kw, "transport": httpx.MockTransport(handler)})
    try:
        return asyncio.run(coro_fn(svc))
    finally:
        svc.httpx.AsyncClient = orig


def test_a_target_call_never_reads_the_installs_settings():
    import httpx
    seen = {}

    def handler(req):
        seen["url"], seen["auth"] = str(req.url), req.headers.get("authorization")
        return httpx.Response(200, json={"clientpkg": [{"file": "a.rpm", "link": "https://s3/x"}]})

    pkgs = _run_with(handler, lambda svc: svc.list_packages(svc.target_from_tenant(_tenant())))
    assert "/site/abc-123/epm/linux/epml/clientpkg" in seen["url"]
    assert seen["auth"] == "Bearer PAT_tenant"
    assert pkgs and pkgs[0]["file"] == "a.rpm"


def test_a_rejected_tenant_token_names_the_tenant_not_settings():
    import httpx

    def handler(req):
        return httpx.Response(401, text="Access denied for this site")

    async def go(svc):
        try:
            await svc.list_packages(svc.target_from_tenant(_tenant()))
        except svc.EpmlError as exc:
            return str(exc)

    msg = _run_with(handler, go)
    assert msg and "this tenant's token" in msg and "Settings" not in msg


def test_the_kind_is_registered_and_verifiable():
    from web_dashboard.services import bt_tenant_service as s, bt_tenant_verify as v
    assert "epml" in s.VALID_KINDS and "epml" in s.VERIFIABLE_KINDS
    assert s.OPTION_KEYS["epml"] == ("site_id",)
    assert s.TENANT_COLUMNS["epml"] == "epml_tenant_id"
    assert "epml" in v._VERIFIERS
    assert s.default_base_url("epml") == "https://api.beyondtrust.io"


def test_the_verifier_makes_the_tabs_read_and_an_empty_list_is_success():
    import httpx
    from web_dashboard.services import bt_tenant_verify as v

    def handler(req):
        assert req.url.path.endswith("/epml/clientpkg") and req.method == "GET"
        return httpx.Response(200, json={"clientpkg": []})

    ok, msg = _run_with(handler, lambda svc: v._verify_epml(_tenant()))
    assert ok and "0 available" in msg


def test_the_route_forwards_no_download_link():
    from web_dashboard.api import pov_epml
    out = pov_epml._public({"file": "a.rpm", "version": "1", "link": "https://s3/signed",
                            "url": "https://s3/other", "arch": "x86_64"})
    assert out == {"file": "a.rpm", "version": "1", "arch": "x86_64"}


def test_the_route_module_has_one_write_and_it_never_mints_or_builds():
    src = open(os.path.join(_ROOT, "web_dashboard", "api", "pov_epml.py"), encoding="utf-8").read()
    assert '"/managed/{env_id}/epml/packages"' in src and "409" in src
    # The packages read stays read-only; the single write is the activation, which queues a
    # job and returns an id. The token is minted inside the bundle fetch, never in this module.
    assert src.count("@router.post(") == 1 and '"/managed/{env_id}/epml/activate"' in src
    for verb in ("router.put", "router.patch", "router.delete",
                 "trigger_build", "get_installation_token"):
        assert verb not in src, verb


class _Patch:
    """Swap attributes for the duration of a ``with`` block."""
    def __init__(self, *triples):
        self.triples = triples

    def __enter__(self):
        self.saved = [(o, n, getattr(o, n)) for o, n, _ in self.triples]
        for o, n, v in self.triples:
            setattr(o, n, v)

    def __exit__(self, *a):
        for o, n, v in self.saved:
            setattr(o, n, v)


def _status(exc):
    return getattr(exc, "status_code", None)


def test_target_resolution_answers_404_and_409_in_words():
    from web_dashboard.api import pov_epml
    from web_dashboard.services import bt_tenant_service, pov_env_service
    env_none = None
    env_blank = SimpleNamespace(epml_tenant_id="")
    env_set = SimpleNamespace(epml_tenant_id="t1")
    from fastapi import HTTPException
    for env, code, word in ((env_none, 404, "No such POV"), (env_blank, 409, "no EPM for Linux tenant")):
        with _Patch((pov_env_service, "get", lambda db, i, e=env: e)):
            try:
                pov_epml._target(None, "x")
            except HTTPException as exc:
                assert _status(exc) == code and word in exc.detail
            else:
                raise AssertionError("expected a refusal")
    # A tenant that cannot resolve, and one resolving without a token, are both 409.
    def boom(db, kind, tid):
        raise bt_tenant_service.BTTenantError("tenant gone")
    with _Patch((pov_env_service, "get", lambda db, i: env_set), (bt_tenant_service, "resolve", boom)):
        try:
            pov_epml._target(None, "x")
        except HTTPException as exc:
            assert _status(exc) == 409 and "tenant gone" in exc.detail
        else:
            raise AssertionError("expected a refusal")
    with _Patch((pov_env_service, "get", lambda db, i: env_set),
                (bt_tenant_service, "resolve", lambda db, kind, tid: _tenant(secret=""))):
        try:
            pov_epml._target(None, "x")
        except HTTPException as exc:
            assert _status(exc) == 409 and "Personal Access Token" in exc.detail
        else:
            raise AssertionError("expected a refusal")
    with _Patch((pov_env_service, "get", lambda db, i: env_set),
                (bt_tenant_service, "resolve", lambda db, kind, tid: _tenant())):
        assert pov_epml._target(None, "x").base.endswith("/site/abc-123/epm/linux")


def test_the_route_lists_whitelisted_fields_and_tolerates_a_status_failure():
    from web_dashboard.api import pov_epml
    from web_dashboard.services import epml_service
    pkgs = [{"file": "a.rpm", "version": "1", "link": "https://s3/signed"}]

    async def lp(target=None):
        return pkgs

    async def st_ok(target=None):
        return {"building": True}

    async def st_bad(target=None):
        raise epml_service.EpmlError("status down")

    with _Patch((pov_epml, "_target", lambda db, i: "T"), (epml_service, "list_packages", lp),
                (epml_service, "get_build_status", st_ok)):
        out = asyncio.run(pov_epml.list_epml_packages("e", db=None, current_user=None))
    assert out == {"packages": [{"file": "a.rpm", "version": "1"}], "building": True}
    with _Patch((pov_epml, "_target", lambda db, i: "T"), (epml_service, "list_packages", lp),
                (epml_service, "get_build_status", st_bad)):
        out = asyncio.run(pov_epml.list_epml_packages("e", db=None, current_user=None))
    assert out["building"] is None and out["packages"]


def test_a_failed_package_list_is_a_502_with_the_reason():
    from fastapi import HTTPException
    from web_dashboard.api import pov_epml
    from web_dashboard.services import epml_service

    async def lp(target=None):
        raise epml_service.EpmlError("rejected")

    with _Patch((pov_epml, "_target", lambda db, i: "T"), (epml_service, "list_packages", lp)):
        try:
            asyncio.run(pov_epml.list_epml_packages("e", db=None, current_user=None))
        except HTTPException as exc:
            assert _status(exc) == 502 and "rejected" in exc.detail
        else:
            raise AssertionError("expected a 502")


def test_the_verifier_reports_a_refusal_and_a_transport_failure_as_values():
    import httpx
    from web_dashboard.services import bt_tenant_verify as v
    ok, msg = asyncio.run(v._verify_epml(_tenant(secret="")))
    assert not ok and "Personal Access Token" in msg

    def handler(req):
        raise httpx.ConnectError("no route")

    ok, msg = _run_with(handler, lambda svc: v._verify_epml(_tenant()))
    assert not ok and "EPM-L at" in msg


def _mix(**kw):
    base = {"pra": False, "password_safe": False, "entitle": False, "insights": False,
            "epml": False, "wired": False, "onboarded": False, "entitle_wired": False,
            "insights_ready": False, "epml_ready": False}
    base.update(kw)
    return base


def test_the_card_walks_out_of_scope_then_needs_wiring_then_ready():
    from web_dashboard.services import pov_cards
    cards = list(pov_cards._CARDS["epml"])
    assert len(cards) == 2 and all(c.target == "#endpoint" for c in cards)
    for c in cards:
        assert pov_cards.card_state(c, _mix())[0] == "out_of_scope"
        assert pov_cards.card_state(c, _mix(epml=True))[0] == "needs_wiring"
        assert pov_cards.card_state(c, _mix(epml=True, epml_ready=True))[0] == "ready"


def test_the_migration_has_both_steps():
    from web_dashboard import schema_migrations as m
    mig = [x for x in m.MIGRATIONS if "epml_tenant" in x.name]
    assert len(mig) == 1 and len(mig[0].steps) == 2
    src = open(os.path.join(_ROOT, "web_dashboard", "schema_migrations.py"), encoding="utf-8").read()
    assert "REFERENCES beyondtrust_tenants(id) ON DELETE SET NULL" in src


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
