"""Grafana governed by Entitle (E10): the HCL, the stack, the guards and the retire path.

No terraform, Portainer or Entitle: the two collaborators are replaced with fakes.
Runs under pytest or standalone:  python tests/test_entitle_grafana.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

os.environ.setdefault("DATABASE_URL", "sqlite:///" + os.path.join(
    os.environ.get("TEMP", "/tmp"), "test_entitle_grafana.db"))

from web_dashboard.services import entitle_grafana_service as eg  # noqa: E402
from web_dashboard.services import entitle_registration_service as ent  # noqa: E402

_STORE: dict = {}


class _Cfg:
    get = staticmethod(lambda k, d="": _STORE.get(k, d))
    set = staticmethod(lambda k, v: _STORE.__setitem__(k, v))


class _Portainer:
    deployed: list = []
    deleted: list = []

    @staticmethod
    async def deploy_stack(**kw):
        _Portainer.deployed.append(kw)
        return {"Id": 7}

    @staticmethod
    async def list_stacks(eid):
        return [{"Id": 7, "Name": "grafana-entitle"}]

    @staticmethod
    async def delete_stack(sid, eid):
        _Portainer.deleted.append((sid, eid))


def _install(register_exc=None, deregister_exc=None):
    _STORE.clear()
    _Portainer.deployed, _Portainer.deleted = [], []
    calls = {"reg": [], "dereg": []}

    async def register_grafana(**kw):
        calls["reg"].append(kw)
        if register_exc:
            raise register_exc
        return {"integration_id": "int-1", "tf_state_json": "{state}"}

    async def deregister(state, ctx=None):
        calls["dereg"].append(state)
        if deregister_exc:
            raise deregister_exc

    eg.config_service = _Cfg
    eg.portainer_service = _Portainer
    eg.ent = type("E", (), {
        "register_grafana": staticmethod(register_grafana),
        "deregister": staticmethod(deregister),
        "EntitleRegistrationError": ent.EntitleRegistrationError})
    return calls


def test_hcl_keys_and_sensitive_password():
    real = ent._cfg
    ent._cfg = lambda k, *a: {"entitle_owner_id": "o", "entitle_workflow_id": "w",
                              "entitle_api_key": "k"}.get(k, "")
    try:
        hcl = ent._generate_grafana_hcl(name="Grafana x", host="g.example.com",
                                        port=3000, username="admin", private=False)
    finally:
        ent._cfg = real
    assert 'name = "grafana"' in hcl
    assert "password = var.grafana_password" in hcl and "sensitive = true" in hcl
    assert "hunter2" not in hcl


def test_register_refuses_url_host_and_blank_password():
    for host in ("https://g.example.com", "g.example.com/x", ""):
        try:
            asyncio.run(ent.register_grafana(name="g", host=host, password="p"))
        except ent.EntitleRegistrationError:
            continue
        raise AssertionError(f"host {host!r} should be refused")
    try:
        asyncio.run(ent.register_grafana(name="g", host="g.example.com", password=""))
    except ent.EntitleRegistrationError:
        return
    raise AssertionError("blank password should be refused")


def test_compose_keeps_password_out_of_the_file():
    text = eg.compose_content(3001)
    assert '"3001:3000"' in text
    assert "${GF_SECURITY_ADMIN_PASSWORD}" in text


def test_validate():
    eg.validate(stack_name="grafana-entitle", public_host="10.0.0.5", port=3000)
    for kw in ({"stack_name": "Bad Name", "public_host": "h", "port": 1},
               {"stack_name": "ok", "public_host": "http://h", "port": 1},
               {"stack_name": "ok", "public_host": "h:3000", "port": 1},
               {"stack_name": "ok", "public_host": "h", "port": 70000}):
        try:
            eg.validate(**kw)
        except eg.GrafanaEntitleError:
            continue
        raise AssertionError(kw)


def test_deploy_registers_with_the_minted_password_and_stores_state():
    calls = _install()
    out = asyncio.run(eg.deploy_and_register(
        endpoint_id=2, stack_name="grafana-entitle", public_host="g.example.com",
        port=3000, private=False))
    pw = _Portainer.deployed[0]["env"][0]["value"]
    assert len(pw) >= 24 and calls["reg"][0]["password"] == pw
    assert _STORE["entitle_grafana_integration_id"] == "int-1"
    assert _STORE["entitle_grafana_tfstate"] == "{state}"
    assert pw not in str(out)


def test_second_deploy_is_refused():
    _install()
    _STORE["entitle_grafana_integration_id"] = "int-1"
    try:
        asyncio.run(eg.deploy_and_register(
            endpoint_id=2, stack_name="grafana-entitle", public_host="g.example.com",
            port=3000, private=False))
    except eg.GrafanaEntitleError as exc:
        assert "already registered" in str(exc)
        assert not _Portainer.deployed
        return
    raise AssertionError("expected a refusal")


def test_failed_registration_says_the_stack_is_running():
    _install(register_exc=ent.EntitleRegistrationError("boom"))
    try:
        asyncio.run(eg.deploy_and_register(
            endpoint_id=2, stack_name="grafana-entitle", public_host="g.example.com",
            port=3000, private=False))
    except eg.GrafanaEntitleError as exc:
        assert "is running" in str(exc) and "boom" in str(exc)
        assert "entitle_grafana_integration_id" not in _STORE
        return
    raise AssertionError("expected a failure")


def test_retire_clears_state_only_when_both_halves_go():
    _install()
    _STORE.update(entitle_grafana_tfstate="{state}", entitle_grafana_integration_id="int-1",
                  entitle_grafana_stack_name="grafana-entitle", entitle_grafana_endpoint_id="2")
    out = asyncio.run(eg.retire())
    assert out == {"integration": "removed", "stack": "removed"}
    assert _Portainer.deleted == [(7, 2)]
    assert not _STORE["entitle_grafana_tfstate"]

    _install(deregister_exc=RuntimeError("tf down"))
    _STORE.update(entitle_grafana_tfstate="{state}", entitle_grafana_stack_name="grafana-entitle",
                  entitle_grafana_endpoint_id="2")
    out = asyncio.run(eg.retire())
    assert "NOT removed" in out["integration"]
    assert _STORE["entitle_grafana_tfstate"] == "{state}", "state is the only handle; keep it"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for f in fns:
        f()
        print("ok", f.__name__)
