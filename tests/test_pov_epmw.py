"""EPM for Windows, slice 2: a POV holds an ``epmw`` tenant and reads it, read-only.

Pins: the column, its migration (inline FK, so an upgraded database equals a fresh one),
the sixth product and its card, the validators and the tenant re-point carrying the new id,
the list readers (defensive about shape, whitelisted fields, bounded), and the route being
GET-only with no install-wide fall-back.

Runs under pytest, or standalone:
    python tests/test_pov_epmw.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-epmw")

from tests.test_epmw import _Mock, _read, _svc, _tenant  # noqa: E402


def test_the_column_and_its_migration_carry_an_inline_foreign_key():
    from web_dashboard import schema_migrations as m
    from web_dashboard.database.models.pov import PovEnvironment
    assert hasattr(PovEnvironment, "epmw_tenant_id")
    mig = [x for x in m.MIGRATIONS if x.name == "0020_pov_epmw_tenant"]
    assert len(mig) == 1
    src = _read("web_dashboard", "schema_migrations.py")
    assert 'REFERENCES beyondtrust_tenants(id) ON DELETE SET NULL' in \
        src.split("0020_pov_epmw_tenant")[1].split("create_index")[0]


def test_it_is_the_sixth_product_with_a_card_and_an_artifact():
    from web_dashboard.services import bt_tenant_service as s, pov_cards as C, pov_use_cases
    assert C.POV_PRODUCTS[-1] == "epmw" and s.TENANT_COLUMNS["epmw"] == "epmw_tenant_id"
    assert C._PRODUCT_ARTIFACT["epmw"] == "epmw_ready"
    ids = [c.id for c in C.cards("epmw")]
    assert ids == ["pov-epmw-instance"]
    env = type("E", (), {"pra_tenant_id": None, "ps_tenant_id": None, "entitle_tenant_id": None,
                         "insights_tenant_id": None, "epml_tenant_id": None,
                         "epmw_tenant_id": "t1"})()
    flags = pov_use_cases.products_for(None, env, wireup={})
    assert flags["epmw"] is True and flags["epmw_ready"] is True


def test_the_selection_validator_and_the_repoint_route_know_the_new_id():
    from web_dashboard.services import bt_tenant_service as s
    assert s.validate_selection(None)["epmw_tenant_id"] is None
    assert "epmw_tenant_id" in _read("web_dashboard", "api", "pov_wiring.py")
    pov = _read("web_dashboard", "api", "pov.py")
    assert pov.count("epmw_tenant_id") >= 4          # request, serialiser, validate, blueprint
    assert "pov_epmw" in pov                          # the router module is registered


def test_a_live_pov_pins_the_tenant_it_uses():
    src = _read("web_dashboard", "services", "bt_tenant_service.py")
    assert "PovEnvironment.epmw_tenant_id == tenant_id" in src


def test_the_lists_are_whitelisted_defensive_and_bounded():
    svc = _svc()
    import httpx

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if req.url.path.endswith("/v3/Computers"):
            assert req.url.params["pageSize"] == str(svc.LIST_LIMIT)
            return httpx.Response(200, json={"data": [
                {"Name": "WIN01", "adapterVersion": "26.1", "secretToken": "NOPE",
                 "nested": {"x": 1}}] + [{"name": f"c{i}"} for i in range(80)]})
        if req.url.path.endswith("/v3/Policies"):
            return httpx.Response(200, json=[{"name": "Base", "revision": 3}, "junk"])
        return httpx.Response(404)

    target = svc.target_from_tenant(_tenant())
    with _Mock(svc, handler):
        computers = asyncio.run(svc.list_computers(target))
        policies = asyncio.run(svc.list_policies(target))
    assert len(computers) == svc.LIST_LIMIT
    assert computers[0] == {"name": "WIN01", "adapterVersion": "26.1"}     # whitelist only
    assert policies == [{"name": "Base", "revision": 3}]
    assert svc._rows({"unexpected": 1}) == [] and svc._rows(None) == []


def test_the_route_is_get_only_and_has_no_install_wide_fallback():
    src = _read("web_dashboard", "api", "pov_epmw.py")
    assert "@router.get(" in src
    for verb in ("@router.post", "@router.put", "@router.patch", "@router.delete"):
        assert verb not in src
    assert "config_service" not in src and "settings." not in src
    assert 'resolve(db, "epmw", env.epmw_tenant_id)' in src


def test_the_tab_and_pickers_are_wired():
    js = _read("web_dashboard", "static", "js", "pov_detail.js")
    html = _read("web_dashboard", "templates", "pov", "detail.html")
    idx = _read("web_dashboard", "static", "js", "pov_index.js")
    assert "{ id: 'epmw'," in js and "tenant: 'epmw_tenant_id'" in js
    assert "povEpmwPanel(env.id)" in html and "function povEpmwPanel" in html
    assert "/epmw/overview" in html                   # via API.get, never a bare fetch
    assert "fetch('/api" not in html.split("function povEpmwPanel")[1]
    assert idx.count("epmw_field") >= 3 and "epmw_tenant_id: pick('epmw')" in idx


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
