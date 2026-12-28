"""The POV's Insights product: a tenant of kind ``insights``, read per POV, never the install's.

Pins: ``target_from_tenant`` is PAT-only and refuses a tenant missing its site or token;
a Target never falls back to the install's own settings; the verifier makes the same read
the POV tab does; the five cards are out of scope without a tenant and need wiring until the
artifact exists; the routes are registered, read-only and 409 without a tenant.

Runs under pytest, or standalone:
    python tests/test_pov_insights.py
"""
import asyncio
import os
import sys
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-insights")


def _tenant(site="abc-123", secret="PAT_tenant", base="", name="Acme"):
    return SimpleNamespace(
        name=name, secret=secret, api_base=base, kind="insights",
        option=lambda k, _site=site: _site if k == "site_id" else "")


def test_target_is_pat_only_and_built_from_the_tenant():
    from web_dashboard.services import insights_service as svc
    t = svc.target_from_tenant(_tenant())
    assert t.base == "https://api.beyondtrust.io/sites/abc-123/insights"
    assert t.headers == {"Authorization": "Bearer PAT_tenant"}
    assert "PAT_tenant" not in repr(t)


def test_a_tenant_missing_its_site_or_token_is_refused_in_words():
    from web_dashboard.services import insights_service as svc
    for bad, word in ((_tenant(site=""), "site ID"), (_tenant(secret=""), "Personal Access Token")):
        try:
            svc.target_from_tenant(bad)
        except svc.InsightsError as exc:
            assert word in str(exc)
        else:
            raise AssertionError("expected a refusal")


def test_a_target_never_falls_back_to_the_installs_settings():
    import httpx
    from web_dashboard.services import insights_service as svc
    seen = {}

    def handler(req):
        seen["url"] = str(req.url)
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json={"items": [], "total_size": 0})

    orig = svc.httpx.AsyncClient
    svc.httpx.AsyncClient = lambda **kw: orig(**{**kw, "transport": httpx.MockTransport(handler)})
    try:
        asyncio.run(svc.list_resource("identities", [("page_size", 1)], svc.target_from_tenant(_tenant())))
    finally:
        svc.httpx.AsyncClient = orig
    assert "/sites/abc-123/insights/v1/identities" in seen["url"]
    assert seen["auth"] == "Bearer PAT_tenant"


def test_the_kind_is_registered_and_verifiable():
    from web_dashboard.services import bt_tenant_service as s, bt_tenant_verify as v
    assert "insights" in s.VALID_KINDS and "insights" in s.VERIFIABLE_KINDS
    assert s.OPTION_KEYS["insights"] == ("site_id",)
    assert "insights" in v._VERIFIERS
    assert s.default_base_url("insights") == "https://api.beyondtrust.io"


def test_validate_selection_carries_the_insights_key():
    from web_dashboard.services import bt_tenant_service as s
    import inspect
    assert "insights_tenant_id" in inspect.signature(s.validate_selection).parameters
    assert "insights_tenant_id" in s.TENANT_COLUMNS["insights"]


def _mix(**kw):
    base = {"pra": False, "password_safe": False, "entitle": False, "insights": False,
            "wired": False, "onboarded": False, "entitle_wired": False, "insights_ready": False}
    base.update(kw)
    return base


def test_the_five_cards_walk_out_of_scope_then_needs_wiring_then_ready():
    from web_dashboard.services import pov_cards
    cards = list(pov_cards._CARDS["insights"])
    assert len(cards) == 5
    assert all(c.target.endswith("#insights") for c in cards)
    for c in cards:
        assert pov_cards.card_state(c, _mix())[0] == "out_of_scope"
        assert pov_cards.card_state(c, _mix(insights=True))[0] == "needs_wiring"
        assert pov_cards.card_state(c, _mix(insights=True, insights_ready=True))[0] == "ready"


def test_products_for_reads_the_pov_row_not_the_install():
    from web_dashboard.services import pov_use_cases
    src = open(os.path.join(_ROOT, "web_dashboard", "services", "pov_use_cases.py"), encoding="utf-8").read()
    assert "insights_tenant_id" in src and '"insights_ready"' in src
    assert callable(pov_use_cases.products_for)


def test_the_routes_are_registered_and_read_only():
    src = open(os.path.join(_ROOT, "web_dashboard", "api", "pov_insights.py"), encoding="utf-8").read()
    assert '"/managed/{env_id}/insights/{resource}"' in src
    assert '"/managed/{env_id}/insights/explain"' in src
    assert "409" in src and "404" in src
    for verb in ("client.put", "client.patch", "client.delete", "router.put", "router.delete", "router.patch"):
        assert verb not in src


def test_the_migration_adds_the_column_and_its_index():
    from web_dashboard import schema_migrations as m
    mig = [x for x in m.MIGRATIONS if "insights_tenant" in x.name]
    assert len(mig) == 1 and len(mig[0].steps) == 2
    src = open(os.path.join(_ROOT, "web_dashboard", "schema_migrations.py"), encoding="utf-8").read()
    assert '"pov_environments", "insights_tenant_id"' in src.replace("\n", " ").replace("  ", " ") \
        or "insights_tenant_id" in src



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
