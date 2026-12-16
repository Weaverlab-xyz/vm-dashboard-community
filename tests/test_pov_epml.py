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


def test_the_route_is_registered_and_read_only():
    src = open(os.path.join(_ROOT, "web_dashboard", "api", "pov_epml.py"), encoding="utf-8").read()
    assert '"/managed/{env_id}/epml/packages"' in src and "409" in src
    for verb in ("router.post", "router.put", "router.patch", "router.delete",
                 "trigger_build", "get_installation_token"):
        assert verb not in src.replace("never builds", "")


def _mix(**kw):
    base = {"pra": False, "password_safe": False, "entitle": False, "insights": False,
            "epml": False, "wired": False, "onboarded": False, "entitle_wired": False,
            "insights_ready": False, "epml_ready": False}
    base.update(kw)
    return base


def test_the_card_walks_out_of_scope_then_needs_wiring_then_ready():
    from web_dashboard.services import pov_cards
    cards = list(pov_cards._CARDS["epml"])
    assert len(cards) == 1 and cards[0].target == "#endpoint"
    c = cards[0]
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
