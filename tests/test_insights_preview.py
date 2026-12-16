"""Identity Security Insights is a preview feature, and every reader of that fact must agree.

Pins: the flag is off by default and demo-only; the router mounts behind it; the client
builds the ``sites/<id>/insights`` path (not EPM-L's ``site/<id>/...``); workload identity
is the default with a PAT fallback; nothing secret reaches ``describe``; and the module
exposes no write verb, because the status-update call was deliberately not built.

Runs under pytest, or standalone:
    python tests/test_insights_preview.py
"""
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-insights-preview")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class _Cfg:
    """Patch ``insights_service._cfg`` with a dict."""
    def __init__(self, svc, values):
        self.svc, self.values = svc, values

    def __enter__(self):
        self.orig = self.svc._cfg
        self.svc._cfg = lambda key, default="": (self.values.get(key) or default).strip()
        return self

    def __exit__(self, *a):
        self.svc._cfg = self.orig


def _svc():
    from web_dashboard.services import insights_service
    return insights_service


def test_flag_is_off_by_default_and_declared_once():
    src = _read("web_dashboard", "config.py")
    assert re.search(r"^\s+insights_enabled: bool = False", src, re.M)
    assert '"insights_enabled": (' in _read("web_dashboard", "api", "setup.py")


def test_flag_is_demo_only():
    ff = _read("web_dashboard", "services", "feature_flags.py")
    demo_only = ff.split("_DEMO_ONLY = (", 1)[1].split("\n)", 1)[0]
    assert '"insights_enabled"' in demo_only


def test_router_is_mounted_behind_the_flag():
    main = _read("web_dashboard", "main.py")
    assert re.search(r'insights_api\.router,\s*dependencies=\[_feature_gate\("insights_enabled"\)\]', main)


def test_router_is_admin_only_and_adds_no_rbac_scope():
    src = _read("web_dashboard", "api", "insights.py")
    assert src.count("Depends(require_admin)") == 8   # every route
    assert src.count("@router.") == 8
    assert "require_permission(" not in src.replace("``require_permission", "")


def test_path_uses_sites_not_site():
    svc = _svc()
    with _Cfg(svc, {"insights_site_id": "{abc-123}/", "insights_auth_mode": "pat"}):
        assert svc.api_base() == "https://api.beyondtrust.io/sites/abc-123/insights"


def test_full_url_is_used_verbatim():
    svc = _svc()
    with _Cfg(svc, {"insights_base_url": "https://gw.example/sites/x/insights/"}):
        assert svc.api_base() == "https://gw.example/sites/x/insights"


def test_workload_is_the_default_mode_and_typos_read_as_pat():
    svc = _svc()
    with _Cfg(svc, {}):
        assert svc.auth_mode() == "workload"
    with _Cfg(svc, {"insights_auth_mode": "wokrload"}):
        assert svc.auth_mode() == "pat"


def test_pat_mode_sends_the_pat_and_demands_one():
    svc = _svc()
    with _Cfg(svc, {"insights_auth_mode": "pat", "insights_pat": "PAT_x"}):
        assert svc.auth_headers() == {"Authorization": "Bearer PAT_x"}
    with _Cfg(svc, {"insights_auth_mode": "pat"}):
        try:
            svc.auth_headers()
        except svc.InsightsError as exc:
            assert "Personal Access Token" in str(exc)
        else:
            raise AssertionError("an empty bearer must never be produced")


def test_missing_site_is_a_remedy_not_a_keyerror():
    svc = _svc()
    with _Cfg(svc, {"insights_auth_mode": "pat", "insights_pat": "PAT_x"}):
        try:
            svc.api_base()
        except svc.InsightsError as exc:
            assert "Site ID" in str(exc)
        else:
            raise AssertionError("no site id must raise")


def test_describe_never_carries_the_pat():
    svc = _svc()
    with _Cfg(svc, {"insights_auth_mode": "pat", "insights_pat": "PAT_SECRET_VALUE",
                    "insights_site_id": "s1"}):
        assert "PAT_SECRET_VALUE" not in repr(svc.describe())


def test_refusals_name_the_right_credential():
    svc = _svc()
    for workload, needle in ((False, "Personal Access Token"), (True, "workload identity")):
        try:
            svc.raise_for_api_error(401, "", "GET /x", workload=workload)
        except svc.InsightsError as exc:
            assert needle in str(exc), str(exc)
    try:
        svc.raise_for_api_error(429, "", "GET /x", workload=False)
    except svc.InsightsError as exc:
        assert "429" in str(exc)


def test_paging_is_page_size_never_limit():
    svc = _svc()
    for resource in svc.ALLOWED:
        assert "page_size" in svc.ALLOWED[resource]
        assert "limit" not in svc.ALLOWED[resource]
    try:
        svc.check_query("identities", [("limit", "1")])
    except svc.InsightsError as exc:
        assert "'limit'" in str(exc) and "page_size" in str(exc)
    else:
        raise AssertionError("limit is an unknown parameter upstream (a 400)")


def test_resource_paths_are_the_ones_the_reference_serves():
    svc = _svc()
    assert svc.PATHS == {"identities": "/v1/identities", "recommendations": "/v1/recommendations",
                         "detections": "/v1/detections", "paths": "/v1/paths"}


def test_filters_are_checked_by_name_and_repeat():
    svc = _svc()
    pairs = [("status[in]", "open,in_progress"), ("recommendation_definition_id[nin]", "a"),
             ("recommendation_definition_id[nin]", "b")]
    assert svc.check_query("recommendations", pairs) == pairs
    try:
        svc.check_query("detections", [("recommendation_definition_id[eq]", "x")])
    except svc.InsightsError:
        pass
    else:
        raise AssertionError("a recommendation filter is not a detection filter")


def test_explain_takes_exactly_one_well_formed_id():
    svc = _svc()
    good = "a" * 32
    assert svc.explain_body("path_id", good) == {"path_id": good}
    for kind, oid in (("nope", good), ("path_id", "A" * 32), ("path_id", "abc"), ("path_id", "")):
        try:
            svc.explain_body(kind, oid)
        except svc.InsightsError:
            continue
        raise AssertionError((kind, oid))


def test_error_envelope_is_read():
    svc = _svc()
    body = '{"error": {"code": "feature_disabled", "message": "AI is off", "request_id": "r"}}'
    try:
        svc.raise_for_api_error(403, body, "POST /x", workload=True)
    except svc.InsightsError as exc:
        # a SITE refusal must not send the operator to fix a registration that is fine
        assert "AI is off" in str(exc) and "Product Scopes" not in str(exc)
    else:
        raise AssertionError("must raise")
    try:
        svc.raise_for_api_error(429, "", "GET /x", workload=False, retry_after="7")
    except svc.InsightsError as exc:
        assert "429" in str(exc) and "7s" in str(exc)


def test_refusals_name_the_right_credential():
    svc = _svc()
    for workload, needle in ((False, "Personal Access Token"), (True, "workload identity")):
        try:
            svc.raise_for_api_error(401, "", "GET /x", workload=workload)
        except svc.InsightsError as exc:
            assert needle in str(exc), str(exc)


def test_the_only_post_is_the_explanation():
    src = _read("web_dashboard", "services", "insights_service.py")
    assert src.count('"POST"') == 1 and '"/v1/ai-explanations"' in src
    assert "client.post" not in src and "client.put" not in src and "client.patch" not in src
    assert "client.delete" not in src
    # the bulk finding status update is not built
    assert not [n for n in dir(_svc()) if n.startswith(("update", "set_"))]


def _wired(handler):
    """``insights_service`` with its HTTP client replaced by a MockTransport."""
    import httpx
    svc = _svc()
    cfg = _Cfg(svc, {"insights_auth_mode": "pat", "insights_pat": "PAT_x", "insights_site_id": "s1"})
    cfg.__enter__()
    orig = svc._client
    svc._client = lambda: httpx.AsyncClient(
        base_url=svc.api_base(), headers={**svc.auth_headers(), "Accept": "application/json"},
        transport=httpx.MockTransport(handler))

    def undo():
        svc._client = orig
        cfg.__exit__()
    return svc, undo


def test_a_list_call_hits_the_right_url_with_the_filters():
    import asyncio
    import httpx
    seen = {}

    def handler(req):
        seen["url"] = str(req.url)
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json={"items": [], "next_page_token": None, "total_size": 0})

    svc, undo = _wired(handler)
    try:
        page = asyncio.run(svc.list_resource("detections", [("status[in]", "open"), ("page_size", 5)]))
    finally:
        undo()
    assert page["total_size"] == 0
    assert seen["url"].startswith("https://api.beyondtrust.io/sites/s1/insights/v1/detections?")
    assert "status%5Bin%5D=open" in seen["url"] and "page_size=5" in seen["url"]
    assert seen["auth"] == "Bearer PAT_x"


def test_the_explanation_streams_ndjson_and_refuses_before_a_byte():
    import asyncio
    import httpx
    good = "b" * 32
    lines = ('{"type":"text","text":"Hello"}\n{"type":"end","stop_reason":"end_turn"}\n')

    def ok(req):
        assert req.method == "POST" and req.url.path.endswith("/v1/ai-explanations")
        import json
        assert json.loads(req.read()) == {"detection_id": good}
        return httpx.Response(200, content=lines.encode(),
                              headers={"content-type": "application/x-ndjson"})

    async def collect(svc):
        return [x async for x in svc.stream_explanation("detection_id", good)]

    svc, undo = _wired(ok)
    try:
        got = asyncio.run(collect(svc))
    finally:
        undo()
    assert [g.decode().strip() for g in got] == lines.strip().split("\n")

    def off(req):
        return httpx.Response(403, json={"error": {"code": "feature_disabled",
                                                   "message": "AI explanations are off"}})
    svc, undo = _wired(off)
    try:
        try:
            asyncio.run(collect(svc))
        except svc.InsightsError as exc:
            assert "AI explanations are off" in str(exc)
        else:
            raise AssertionError("a 403 must raise before any line is yielded")
    finally:
        undo()


def test_platform_identity_knows_the_product():
    from web_dashboard.services import bt_platform_identity as bpi
    assert "insights" in bpi.PRODUCTS and "insights" in bpi._LABELS


def test_pat_is_a_registered_secret():
    from web_dashboard.services.secret_hygiene import SECRET_KEYS
    assert "insights_pat" in SECRET_KEYS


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
