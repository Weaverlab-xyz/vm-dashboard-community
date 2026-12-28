"""Entra roles Entitle granted: matched, labelled, and left out of standing privilege.

Mocked only: Graph and Entitle go to httpx.MockTransport. The load-bearing tests: a
``jit`` or ``policy`` Entitle permission for the same person and role takes an
assignment out of the permanent-privilege finding; an ``external``-only one, another
person or another role does not; and an Entitle failure leaves the finding as it was.

Run: python tests/test_entra_entitle.py   (or under pytest)
"""
import asyncio
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="entra-entitle-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-entra-entitle")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("entra_entitle")

import httpx  # noqa: E402

import test_entra_governance as tg  # noqa: E402
from web_dashboard.services import entitle_public_api as api  # noqa: E402
from web_dashboard.services import entra_entitle as ee  # noqa: E402

INTEGRATION = "00000000-0000-0000-0000-0000000000aa"
M365 = "00000000-0000-0000-0000-0000000000bb"
INTEGRATIONS = [
    {"id": INTEGRATION, "name": "Contoso Entra", "application": {"name": "Entra ID"}},
    {"id": M365, "name": "Contoso M365 admin", "application": {"name": "Microsoft 365 admin center"}},
    {"id": "gh", "name": "GitHub", "application": {"name": "GitHub"}},
]


def _cfg(key):
    return {"entitle_api_url": "https://api.entitle.io/v1",
            "entitle_api_token": "fake-token"}.get(key, "")


def _perm(email="alice@example.test", euid="", role="Global Administrator", ext="",
          types=("jit",)):
    return {"permissionId": "p-" + email, "createdAt": "2026-12-22T08:00:00.000Z",
            "account": {"id": "a", "name": email.split("@")[0], "euid": euid, "email": email,
                        "createdAt": "2025-01-01T00:00:00.000Z",
                        "integration": {"id": INTEGRATION, "name": "M365",
                                        "application": {"name": "Microsoft 365"}}},
            "role": {"id": "r", "name": role, "externalId": ext,
                     "resource": {"id": "res", "name": "Directory roles", "externalId": "",
                                  "type": "Directory role",
                                  "integration": {"id": INTEGRATION, "name": "M365",
                                                  "application": {"name": "Microsoft 365"}}}},
            "types": list(types), "path": "direct"}


class _Entitle:
    """Serves the integrations list, and ``perms`` for the M365 integration (``by`` maps
    other integration ids to their own lists)."""

    def __init__(self, perms=None, status=200, pages=None, by=None, integrations=None):
        self.perms, self.status, self.pages, self.calls = perms or [], status, pages, []
        self.by = by or {}
        self.integrations = INTEGRATIONS if integrations is None else integrations

    def __call__(self, request):
        assert request.method == "GET"
        params = dict(request.url.params)
        self.calls.append((request.url.path, params))
        if request.url.path == "/public/v1/integrations":
            return httpx.Response(200, json={"result": self.integrations})
        assert request.url.path == "/public/v1/permissions"
        if params["integrationId"] in self.by:
            return httpx.Response(200, json={"result": self.by[params["integrationId"]]})
        if params["integrationId"] != M365:
            return httpx.Response(200, json={"result": []})
        if self.status != 200:
            return httpx.Response(self.status, json={"message": "internal detail"})
        if self.pages is not None:
            page = int(request.url.params["page"])
            return httpx.Response(200, json={"result": self.pages[page - 1] if page <= len(self.pages) else []})
        return httpx.Response(200, json={"result": self.perms,
                                         "pagination": {"page": 1, "perPage": 100,
                                                        "totalResults": len(self.perms),
                                                        "totalPages": 1}})


def _check(entitle, integration=INTEGRATION, cfg=_cfg):
    return asyncio.run(ee.read(integration, "M365", cfg=cfg, tp=httpx.MockTransport(entitle)))


def _body():
    return tg._run(tg._Graph())


def _permanent(out):
    return next((f for f in out["findings"] if f["id"] == "permanent_privileged"), None)


# ── reading Entitle ────────────────────────────────────────────────────────────

def test_the_read_asks_the_pinned_integration_and_keeps_only_entitle_grants():
    entitle = _Entitle([_perm(), _perm("bob@example.test", types=("external",)),
                        _perm("carol@example.test", types=("external", "policy"))])
    out = _check(entitle)
    assert out["state"] == "ok" and not out["truncated"]
    # The pin, then the Microsoft 365 integration that grants the roles; not GitHub.
    assert out["integrations"] == ["M365", "Contoso M365 admin"]
    assert entitle.calls == [
        ("/public/v1/integrations", {"page": "1", "perPage": "100"}),
        ("/public/v1/permissions", {"integrationId": INTEGRATION, "page": "1", "perPage": "100"}),
        ("/public/v1/permissions", {"integrationId": M365, "page": "1", "perPage": "100"})]
    # external alone is Entitle reporting what Entra has; it did not grant it.
    assert [p["account_email"] for p in out["permissions"]] == ["alice@example.test",
                                                                "carol@example.test"]
    assert out["permissions"][1]["types"] == ["external", "policy"]


def test_unlinked_unconfigured_and_refused_are_said_not_empty():
    assert _check(_Entitle(), integration="")["state"] == "not_linked"
    assert _check(_Entitle(), cfg=lambda k: "")["state"] == "not_configured"
    refused = _check(_Entitle(status=403))
    assert refused["state"] == "error" and "refused" in refused["detail"]
    # Entitle's own body never reaches the page.
    assert "internal detail" not in refused["detail"]
    assert _check(_Entitle(status=500))["detail"] == "Entitle answered HTTP 500."


def test_the_pin_alone_is_read_when_nothing_else_looks_like_microsoft():
    entitle = _Entitle(by={INTEGRATION: [_perm()]}, integrations=[INTEGRATIONS[2]])
    out = _check(entitle)
    assert out["integrations"] == ["M365"] and len(out["permissions"]) == 1
    many = [{"id": f"i{n}", "name": f"Entra {n}", "application": {"name": "Entra ID"}}
            for n in range(9)]
    assert len(ee.pick(many, INTEGRATION)) == ee.MAX_INTEGRATIONS
    assert ee.pick([{"id": "x", "application": "Office 365"}], "p")[1] == ("x", "x")


def test_a_full_last_page_says_truncated():
    full = [_perm(f"u{i}@example.test") for i in range(api.PER_PAGE)]
    saved = ee.MAX_PAGES
    ee.MAX_PAGES = 2
    try:
        out = _check(_Entitle(pages=[full, full, full]))
    finally:
        ee.MAX_PAGES = saved
    assert out["truncated"] and len(out["permissions"]) == 2 * api.PER_PAGE
    assert _check(_Entitle([_perm()]))["truncated"] is False


def test_odd_shapes_do_not_break_the_summary():
    s = ee.summarize({"account": "x", "role": None, "types": "jit"})
    assert s["account_email"] == "" and s["role"] == "" and s["types"] == []


# ── matching and the finding ───────────────────────────────────────────────────

def test_an_entitle_grant_is_labelled_and_leaves_the_finding():
    body = _body()
    assert _permanent(body)["count"] == 1      # Alice's Global Administrator
    out = ee.annotate(body, _check(_Entitle([_perm()])))
    alice = next(r for r in out["active"]["items"] if r["principal"] == "Alice")
    assert alice["entitle"] == ["jit"]
    assert _permanent(out) is None
    assert out["entitle"]["matched"] == 1 and "permissions" not in out["entitle"]
    # The cached body is not changed.
    assert "entitle" not in next(r for r in body["active"]["items"] if r["principal"] == "Alice")


def test_matching_by_object_id_and_role_id_too():
    perm = _perm(email="", euid=tg.ALICE.upper(), role="", ext=tg.GA, types=("policy",))
    out = ee.annotate(_body(), _check(_Entitle([perm])))
    assert _permanent(out) is None
    assert next(r for r in out["active"]["items"] if r["principal"] == "Alice")["entitle"] == ["policy"]


def test_matching_by_the_users_mail_when_it_is_not_their_upn():
    # Entitle knows Alice by her mail; her UPN is another name.
    out = ee.annotate(_body(), _check(_Entitle([_perm("Alice.Smith@example.test")])))
    assert _permanent(out) is None and out["entitle"]["matched"] == 1


def test_another_person_another_role_or_external_only_still_counts():
    for perm in (_perm("bob@example.test"), _perm(role="Global Reader"),
                 _perm(types=("external",))):
        out = ee.annotate(_body(), _check(_Entitle([perm])))
        assert _permanent(out)["count"] == 1, perm
        assert out["entitle"]["matched"] == 0


def test_a_failed_check_changes_nothing_but_says_so():
    body = _body()
    for entitle in (_check(_Entitle(status=403)), _check(_Entitle(), integration="")):
        out = ee.annotate(body, entitle)
        assert out["findings"] == body["findings"]
        assert out["entitle"]["state"] in ("error", "not_linked")
        assert all("entitle" not in r for r in out["active"]["items"])


def test_only_an_ok_check_is_applied_whatever_it_carries():
    stale = ee.check("error", "Entitle could not be reached.",
                     permissions=[ee.summarize(_perm())])
    out = ee.annotate(_body(), stale)
    assert _permanent(out)["count"] == 1 and out["entitle"]["matched"] == 0


def test_a_body_without_its_parts_is_annotated_without_findings():
    out = ee.annotate({"active": {}, "eligible": {}, "policies": {}},
                      ee.check("ok", permissions=[]))
    assert "findings" not in out and out["entitle"]["state"] == "ok"


# ── the route and the page ─────────────────────────────────────────────────────

def test_the_route_checks_the_directorys_pinned_integration_through_the_cache():
    from web_dashboard.api import entra_governance as route
    from web_dashboard.services import cache_service, directory_service

    row = tg._Row("d1", "entra_id")
    row.entitle_integration_id, row.entitle_integration_name = INTEGRATION, "M365"
    keys, asked = [], {}

    async def cached(key, ttl, fetch):
        keys.append(key)
        return await fetch(), "2026-12-22T00:00:00"

    graph_body = _body()

    async def idp_call(r, fn):
        return graph_body

    async def entitle_read(integration, name="", **kw):
        asked["integration"] = (integration, name)
        return ee.check("ok", integrations=[name], permissions=[ee.summarize(_perm())])

    saved = (directory_service.list_directories, cache_service.get_or_refresh,
             directory_service.idp_call, ee.read)
    try:
        directory_service.list_directories = lambda db: [row]
        cache_service.get_or_refresh = cached
        directory_service.idp_call = idp_call
        ee.read = entitle_read
        out = asyncio.run(route.read("d1", db=None, _=None))
    finally:
        (directory_service.list_directories, cache_service.get_or_refresh,
         directory_service.idp_call, ee.read) = saved
    assert keys == ["entra_governance:d1", f"entra_entitle:d1:{INTEGRATION}"]
    assert asked["integration"] == (INTEGRATION, "M365")
    assert out["entitle"]["matched"] == 1 and _permanent(out) is None


def test_the_module_only_sends_gets_to_the_permissions_list():
    src = tg._read("web_dashboard", "services", "entra_entitle.py")
    assert "get_paged(PATH" in src and "get_one" not in src
    for verb in (".post(", ".put(", ".patch(", ".delete("):
        assert verb not in src, verb


def test_the_page_labels_entitle_grants():
    page = tg._read("web_dashboard", "templates", "privileged_access", "index.html")
    assert "via Entitle" in page and "entitleText(d.read.entitle)" in page
    assert "When the Entitle grant ends" in page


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
