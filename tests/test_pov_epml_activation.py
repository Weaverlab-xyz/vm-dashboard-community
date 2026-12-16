"""Activating the EPM for Linux agent on a POV guest, against the CUSTOMER's site.

Pins the properties the slice exists for: the installation token is minted from the POV's own
tenant (never the install's), for the shortest life the API allows, and is never written to a
job row or a response; a POV run with no tenant is refused rather than falling back; the
guest must be Linux; the play is built in and binds the token no_log.

Runs under pytest, or standalone:
    python tests/test_pov_epml_activation.py
"""
import asyncio
import json
import os
import sys
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-epml-activation")

SECRET = "PAT_customer_secret_value"
TOKEN = "INSTALL_TOKEN_abc123"


class _Patch:
    def __init__(self, *triples):
        self.triples = triples

    def __enter__(self):
        self.saved = [(o, n, getattr(o, n)) for o, n, _ in self.triples]
        for o, n, v in self.triples:
            setattr(o, n, v)

    def __exit__(self, *a):
        for o, n, v in self.saved:
            setattr(o, n, v)


def _tenant(site="abc-123", secret=SECRET):
    return SimpleNamespace(
        name="Acme", secret=secret, api_base="", kind="epml",
        option=lambda k, _s=site: _s if k == "site_id" else "")


def _env(tenant_id="t1"):
    return SimpleNamespace(id="env1", name="Acme POV", epml_tenant_id=tenant_id,
                           workgroup="wg")


def _vm(os_family="linux"):
    return SimpleNamespace(name="web01", private_ip="10.0.0.5", platform_vm_id="p-1",
                           guest_os=os_family)


# ── the token ────────────────────────────────────────────────────────────────

def _mint(handler, **kw):
    import httpx
    from web_dashboard.services import epml_service as svc
    orig = svc.httpx.AsyncClient
    svc.httpx.AsyncClient = lambda **k: orig(**{**k, "transport": httpx.MockTransport(handler)})
    try:
        return asyncio.run(svc.get_installation_token(**kw))
    finally:
        svc.httpx.AsyncClient = orig


def test_a_token_is_minted_from_the_targets_site_with_the_targets_pat():
    import httpx
    from web_dashboard.services import epml_service as svc
    seen = {}

    def handler(req):
        seen["url"], seen["auth"] = str(req.url), req.headers.get("authorization")
        return httpx.Response(200, json={"token": TOKEN})

    got = _mint(handler, expiry_minutes=30, target=svc.target_from_tenant(_tenant()))
    assert got == TOKEN
    assert "/site/abc-123/epm/linux/btplatform/installationtoken" in seen["url"]
    assert "expiry=30" in seen["url"]
    assert seen["auth"] == "Bearer " + SECRET


def test_a_rejected_pov_token_request_names_the_tenant_not_settings():
    import httpx
    from web_dashboard.services import epml_service as svc

    def handler(req):
        return httpx.Response(403, text="no")

    try:
        _mint(handler, target=svc.target_from_tenant(_tenant()))
    except svc.EpmlError as exc:
        assert "tenant" in str(exc) and "Settings" not in str(exc)
    else:
        raise AssertionError("expected a refusal")


def test_resolve_mints_a_pov_token_short_lived_and_scrubs_it():
    from web_dashboard.services import ansible_credentials as ac, epml_service

    calls = []

    async def fake(expiry_minutes=480, target=None):
        calls.append((expiry_minutes, target))
        return TOKEN

    with _Patch((epml_service, "get_installation_token", fake)):
        out = asyncio.run(ac.resolve(None, epml_token_var="epml_installation_token",
                                     epml_target="POV-TARGET"))
        own = asyncio.run(ac.resolve(None, epml_token_var="epml_installation_token"))
    assert calls[0] == (ac.POV_TOKEN_MINUTES, "POV-TARGET")
    assert ac.POV_TOKEN_MINUTES == epml_service.TOKEN_MIN_MINUTES
    assert out.extra_vars["epml_installation_token"] == TOKEN and TOKEN in out.scrub
    # A run that is not a POV's is unchanged: the install's own site, the default life.
    assert calls[1] == (480, None) and own.extra_vars["epml_installation_token"] == TOKEN


# ── which tenant ─────────────────────────────────────────────────────────────

def test_a_pov_with_no_tenant_is_refused_never_sent_to_the_installs_site():
    from web_dashboard.services import pov_epml_agent as pea
    try:
        pea.target_for_env(None, _env(tenant_id=""))
    except pea.PovEpmlError as exc:
        assert "no EPM for Linux tenant" in str(exc) and "never used" in str(exc)
    else:
        raise AssertionError("expected a refusal")


def test_an_unresolvable_tenant_is_a_refusal_in_words():
    from web_dashboard.services import bt_tenant_service, pov_epml_agent as pea

    def boom(db, kind, tid):
        raise bt_tenant_service.BTTenantError("tenant disabled")

    with _Patch((bt_tenant_service, "resolve", boom)):
        try:
            pea.target_for_env(None, _env())
        except pea.PovEpmlError as exc:
            assert "tenant disabled" in str(exc)
        else:
            raise AssertionError("expected a refusal")


def test_target_for_env_builds_the_pov_tenants_target():
    from web_dashboard.services import bt_tenant_service, pov_epml_agent as pea
    with _Patch((bt_tenant_service, "resolve", lambda db, k, t: _tenant())):
        t = pea.target_for_env(None, _env())
    assert t.base.endswith("/site/abc-123/epm/linux")


def test_the_bundle_picks_the_pov_target_and_refuses_rather_than_falling_back():
    from web_dashboard.services import agent_ansible_bundle as aab, pov_epml_agent as pea

    # No token requested, or not a POV run: the install's own site (None), as before.
    assert aab._epml_target_for(None, {"epml_token_var": "", "pov_environment_id": "e"}) is None
    assert aab._epml_target_for(None, {"epml_token_var": "v", "pov_environment_id": ""}) is None

    def none(db, env_id):
        raise pea.PovEpmlError("this POV has no EPM for Linux tenant")

    with _Patch((pea, "target_for_env", none)):
        try:
            aab._epml_target_for(None, {"epml_token_var": "v", "pov_environment_id": "e"})
        except aab.BundleError as exc:
            assert "no EPM for Linux tenant" in str(exc)
        else:
            raise AssertionError("a POV run with no tenant must be refused")

    with _Patch((pea, "target_for_env", lambda db, e: "T:" + e)):
        got = aab._epml_target_for(None, {"epml_token_var": "v", "pov_environment_id": "e9"})
    assert got == "T:e9"


# ── queueing ─────────────────────────────────────────────────────────────────

def _queue(env, vm, created=None):
    from web_dashboard.services import job_service, pov_epml_agent as pea, pov_guest_step

    def create_job(db, **kw):
        created.append(kw)
        return SimpleNamespace(id="job-1")

    with _Patch((pea, "target_for_env", lambda db, e: "T"),
                (pov_guest_step, "preflight", lambda db, e, **k: (SimpleNamespace(id="ag"), vm)),
                (job_service, "create_job", create_job)):
        return pea.queue(None, env, vm_name="web01", created_by="sam")


def test_queue_writes_a_var_name_and_ids_never_a_token():
    from web_dashboard.services import pov_epml_agent as pea
    created = []
    job = _queue(_env(), _vm(), created)
    assert job.id == "job-1"
    kw = created[0]
    meta = kw["metadata"]
    assert kw["job_type"] == "agent_ansible" and kw["agent_id"] == "ag"
    assert meta["asset"] == pea.ASSET == "builtin:pov-epml-activate"
    assert meta["epml_token_var"] == pea.TOKEN_VAR
    assert meta["pov_environment_id"] == "env1" and meta["pov_vm_id"] == "p-1"
    assert meta["transport"] == "ssh" and meta["target_port"] == 22
    assert meta["target_host"] == "10.0.0.5"
    blob = json.dumps(meta, default=str)
    for secret in (SECRET, TOKEN):
        assert secret not in blob


def test_a_windows_guest_is_refused_in_words():
    from web_dashboard.services import pov_epml_agent as pea
    try:
        _queue(_env(), _vm("windows"), [])
    except pea.PovEpmlError as exc:
        assert "not a Linux guest" in str(exc)
    else:
        raise AssertionError("expected a refusal")


def test_the_tenant_is_checked_before_the_guest_plumbing():
    from web_dashboard.services import pov_epml_agent as pea, pov_guest_step
    called = []

    def pf(*a, **k):
        called.append(1)
        return None, None

    with _Patch((pov_guest_step, "preflight", pf)):
        try:
            pea.preflight(None, _env(tenant_id=""), vm_name="web01")
        except pea.PovEpmlError as exc:
            assert "no EPM for Linux tenant" in str(exc)
        else:
            raise AssertionError("expected a refusal")
    assert not called


def test_a_guest_step_refusal_keeps_its_remedy():
    from web_dashboard.services import pov_epml_agent as pea, pov_guest_step

    def pf(*a, **k):
        raise pov_guest_step.GuestStepError("Press Rebuild control node to rewrite it")

    with _Patch((pea, "target_for_env", lambda db, e: "T"), (pov_guest_step, "preflight", pf)):
        try:
            pea.preflight(None, _env(), vm_name="web01")
        except pea.PovEpmlError as exc:
            assert "Rebuild control node" in str(exc)
        else:
            raise AssertionError("expected a refusal")


# ── the route ────────────────────────────────────────────────────────────────

def _status(exc):
    return getattr(exc, "status_code", None)


def test_the_route_answers_404_409_and_202_in_words():
    from web_dashboard.api import pov_epml
    from web_dashboard.services import pov_env_service, pov_epml_agent as pea

    body = pov_epml.ActivateRequest(vm_name="web01")
    user = SimpleNamespace(username="sam")

    with _Patch((pov_env_service, "get", lambda db, i: None)):
        try:
            pov_epml.activate_epml_agent("e", body, db=None, current_user=user)
        except Exception as exc:  # noqa: BLE001
            assert _status(exc) == 404

    env = _env()
    with _Patch((pov_env_service, "get", lambda db, i: env),
                (pov_env_service, "may_act_on", lambda e: (False, "POV is closed"))):
        try:
            pov_epml.activate_epml_agent("e", body, db=None, current_user=user)
        except Exception as exc:  # noqa: BLE001
            assert _status(exc) == 409 and "closed" in str(exc.detail)

    def refuse(db, e, **k):
        raise pea.PovEpmlError("Press Rebuild control node")

    with _Patch((pov_env_service, "get", lambda db, i: env),
                (pov_env_service, "may_act_on", lambda e: (True, "")),
                (pea, "queue", refuse)):
        try:
            pov_epml.activate_epml_agent("e", body, db=None, current_user=user)
        except Exception as exc:  # noqa: BLE001
            assert _status(exc) == 409 and "Rebuild" in str(exc.detail)

    with _Patch((pov_env_service, "get", lambda db, i: env),
                (pov_env_service, "may_act_on", lambda e: (True, "")),
                (pea, "queue", lambda db, e, **k: SimpleNamespace(id="job-9"))):
        out = pov_epml.activate_epml_agent("e", body, db=None, current_user=user)
    assert out == {"job_id": "job-9"}


# ── the play and the cards ───────────────────────────────────────────────────

def test_the_play_is_builtin_binds_the_token_var_and_hides_it():
    import yaml
    from web_dashboard.services import agent_ansible_bundle as aab, pov_epml_agent as pea
    name = pea.ASSET.split(":", 1)[1]
    assert name in aab.BUILTIN_PLAYBOOKS
    path = os.path.join(_ROOT, "web_dashboard", "services", "builtin_playbooks", name + ".yml")
    text = open(path, encoding="utf-8").read()
    play = yaml.safe_load(text)[0]
    assert pea.TOKEN_VAR in text
    # The task that puts the token on a command line must not be displayed by Ansible.
    spend = [t for t in play["tasks"]
             if pea.TOKEN_VAR in str(t.get("ansible.builtin.command", ""))]
    assert spend and all(t.get("no_log") is True for t in spend)
    # "not activated" contains "activated": the play must not treat it as already active.
    assert "not activated" in text


def test_the_epml_product_now_has_the_activation_card():
    from web_dashboard.services import pov_cards
    ids = [c.id for c in pov_cards._CARDS["epml"]]
    assert ids == ["pov-endpoint-agent-packages", "pov-endpoint-activate-agent"]
    card = pov_cards._CARDS["epml"][1]
    assert card.target == "#endpoint" and card.requires_products == ("epml",)
    assert card.docs == "beyondtrust/epml"


# ── installing the package ───────────────────────────────────────────────────

LINK = "https://s3.example/pkg.rpm?X-Amz-Signature=SECRETSIG"


def test_candidates_are_installable_only_and_carry_the_link():
    from web_dashboard.services import epml_service, pov_epml_agent as pea

    async def lp(target=None):
        return [{"file": "epml-client.x86_64.rpm", "arch": "x86_64", "link": LINK},
                {"file": "epml-client.amd64.deb", "arch": "amd64", "link": LINK + "2"},
                {"file": "notes.txt", "arch": "", "link": LINK + "3"},
                {"file": "nolink.rpm", "arch": "x86_64"}]

    with _Patch((epml_service, "list_packages", lp)):
        got = asyncio.run(pea.package_candidates("T"))
    assert [c["file"] for c in got] == ["epml-client.x86_64.rpm", "epml-client.amd64.deb"]
    assert all(set(c) == {"file", "arch", "link"} for c in got)


def test_no_installable_package_or_a_failed_list_is_a_refusal_in_words():
    from web_dashboard.services import epml_service, pov_epml_agent as pea

    async def empty(target=None):
        return [{"file": "notes.txt", "link": LINK}]

    async def down(target=None):
        raise epml_service.EpmlError("site down")

    for fn, word in ((empty, "no installable"), (down, "site down")):
        with _Patch((epml_service, "list_packages", fn)):
            try:
                asyncio.run(pea.package_candidates("T"))
            except pea.PovEpmlError as exc:
                assert word in str(exc)
            else:
                raise AssertionError("expected a refusal")


def test_install_binds_a_var_name_only_and_default_does_not():
    from web_dashboard.services import pov_epml_agent as pea
    plain, inst = [], []
    _queue(_env(), _vm(), plain)
    from web_dashboard.services import job_service, pov_guest_step
    with _Patch((pea, "target_for_env", lambda db, e: "T"),
                (pov_guest_step, "preflight",
                 lambda db, e, **k: (SimpleNamespace(id="ag"), _vm())),
                (job_service, "create_job", lambda db, **kw: inst.append(kw) or SimpleNamespace(id="j"))):
        pea.queue(None, _env(), vm_name="web01", install=True)
    assert plain[0]["metadata"]["epml_package_var"] == ""
    meta = inst[0]["metadata"]
    assert meta["epml_package_var"] == pea.PACKAGE_VAR == "epml_packages"
    assert "Install and activate" in meta["description"]
    assert "http" not in json.dumps(meta, default=str)


def test_the_bundle_refuses_a_package_var_without_a_pov():
    from web_dashboard.services import agent_ansible_bundle as aab
    try:
        aab._epml_target_for(None, {"epml_package_var": "epml_packages",
                                    "pov_environment_id": ""})
    except aab.BundleError as exc:
        assert "POV run" in str(exc)
    else:
        raise AssertionError("expected a refusal")


def test_the_bundle_binds_candidates_and_scrubs_every_link():
    from web_dashboard.services import agent_ansible_bundle as aab
    src = open(aab.__file__, encoding="utf-8").read()
    # Source-level pin: the assembly path needs a database and an agent, so what is pinned is
    # that the links reach the scrub set and the var is bound through the reserved-name filter.
    assert "scrub.extend(c[\"link\"] for c in candidates)" in src
    assert "package_vars" in src and "_RESERVED_VAR.match" in src


def test_the_play_installs_only_when_missing_and_hides_every_url_task():
    import yaml
    from web_dashboard.services import pov_epml_agent as pea
    path = os.path.join(_ROOT, "web_dashboard", "services", "builtin_playbooks",
                        "pov-epml-activate.yml")
    play = yaml.safe_load(open(path, encoding="utf-8").read())[0]
    block = [t for t in play["tasks"] if "block" in t][0]
    assert block["when"] == "not pbactivate_bin.stat.exists"
    assert pea.PACKAGE_VAR in json.dumps(play["vars"])
    for t in block["block"] + block["always"]:
        if "link" in json.dumps(t) or "get_url" in json.dumps(t):
            assert t.get("no_log") is True, t["name"]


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
