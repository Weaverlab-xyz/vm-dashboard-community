"""SQL Server governed by Entitle (E4): the stack, the licence gate, the guards, retire.

No terraform, Portainer or Entitle: collaborators are fakes.
Runs under pytest or standalone:  python tests/test_entitle_sqlserver.py
"""
import asyncio
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

os.environ.setdefault("DATABASE_URL", "sqlite:///" + os.path.join(
    os.environ.get("TEMP", "/tmp"), "test_entitle_sqlserver.db"))

from web_dashboard.services import entitle_registration_service as ent  # noqa: E402
from web_dashboard.services import entitle_sqlserver_service as es  # noqa: E402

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
        return {"Id": 9}

    @staticmethod
    async def list_stacks(eid):
        return [{"Id": 9, "Name": "sqlserver-entitle"}]

    @staticmethod
    async def delete_stack(sid, eid):
        _Portainer.deleted.append((sid, eid))


def _install(register_exc=None, deregister_exc=None):
    _STORE.clear()
    _Portainer.deployed, _Portainer.deleted = [], []
    calls = {"reg": [], "dereg": []}

    async def register_database(**kw):
        calls["reg"].append(kw)
        if register_exc:
            raise register_exc
        return {"integration_id": "int-9", "tf_state_json": "{state}"}

    async def deregister(state, ctx=None):
        calls["dereg"].append(state)
        if deregister_exc:
            raise deregister_exc

    es.config_service = _Cfg
    es.portainer_service = _Portainer
    es.ent = type("E", (), {
        "register_database": staticmethod(register_database),
        "deregister": staticmethod(deregister),
        "EntitleRegistrationError": ent.EntitleRegistrationError})
    return calls


def _go(**over):
    kw = dict(endpoint_id=2, stack_name="sqlserver-entitle", public_host="sql.example.com",
              port=1433, private=False, eula_accepted=True)
    kw.update(over)
    return asyncio.run(es.deploy_and_register(**kw))


def test_the_compose_file_accepts_nothing_itself():
    text = es.compose_content(1444)
    assert '"1444:1433"' in text and "2019" in text
    assert "ACCEPT_EULA: ${ACCEPT_EULA}" in text, "acceptance must come from the caller"
    assert "ACCEPT_EULA: Y" not in text and "ACCEPT_EULA=Y" not in text
    assert "MSSQL_SA_PASSWORD: ${MSSQL_SA_PASSWORD}" in text


def test_minted_password_meets_the_complexity_rule():
    for _ in range(50):
        pw = es.mint_password()
        assert len(pw) >= 8
        classes = sum(bool(re.search(p, pw)) for p in ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]"))
        assert classes >= 3, pw


def test_nothing_deploys_without_the_licence():
    calls = _install()
    try:
        _go(eula_accepted=False)
    except es.SqlServerEntitleError as exc:
        assert "licence" in str(exc).lower()
        assert not _Portainer.deployed and not calls["reg"]
        return
    raise AssertionError("expected a refusal")


def test_validate_reuses_the_host_and_name_rules():
    for kw in ({"stack_name": "Bad Name", "public_host": "h", "port": 1},
               {"stack_name": "ok", "public_host": "http://h", "port": 1},
               {"stack_name": "ok", "public_host": "h", "port": 0}):
        try:
            es.validate(eula_accepted=True, **kw)
        except es.SqlServerEntitleError:
            continue
        raise AssertionError(kw)


def test_deploy_registers_sa_with_the_minted_password_and_pins_2019():
    calls = _install()
    out = _go()
    env = {e["key"]: e["value"] for e in _Portainer.deployed[0]["env"]}
    assert env["ACCEPT_EULA"] == "Y" and len(env["MSSQL_SA_PASSWORD"]) >= 8
    reg = calls["reg"][0]
    assert reg["engine"] == "sqlserver" and reg["username"] == "sa" and reg["version"] == "2019"
    assert reg["password"] == env["MSSQL_SA_PASSWORD"]
    assert _STORE["entitle_sqlserver_integration_id"] == "int-9"
    assert env["MSSQL_SA_PASSWORD"] not in str(out)


def test_second_deploy_is_refused():
    _install()
    _STORE["entitle_sqlserver_integration_id"] = "int-9"
    try:
        _go()
    except es.SqlServerEntitleError as exc:
        assert "already registered" in str(exc) and not _Portainer.deployed
        return
    raise AssertionError("expected a refusal")


def test_failed_registration_says_the_stack_is_running():
    _install(register_exc=ent.EntitleRegistrationError("boom"))
    try:
        _go()
    except es.SqlServerEntitleError as exc:
        assert "is running" in str(exc) and "boom" in str(exc)
        assert "entitle_sqlserver_integration_id" not in _STORE
        return
    raise AssertionError("expected a failure")


def test_retire_keeps_state_unless_both_halves_go():
    _install()
    _STORE.update(entitle_sqlserver_tfstate="{state}", entitle_sqlserver_integration_id="int-9",
                  entitle_sqlserver_stack_name="sqlserver-entitle",
                  entitle_sqlserver_endpoint_id="2")
    out = asyncio.run(es.retire())
    assert out == {"integration": "removed", "stack": "removed"}
    assert _Portainer.deleted == [(9, 2)] and not _STORE["entitle_sqlserver_tfstate"]

    _install(deregister_exc=RuntimeError("tf down"))
    _STORE.update(entitle_sqlserver_tfstate="{state}",
                  entitle_sqlserver_stack_name="sqlserver-entitle",
                  entitle_sqlserver_endpoint_id="2")
    out = asyncio.run(es.retire())
    assert "NOT removed" in out["integration"]
    assert _STORE["entitle_sqlserver_tfstate"] == "{state}"


if __name__ == "__main__":
    for f in [v for k, v in sorted(globals().items()) if k.startswith("test_")]:
        f()
        print("ok", f.__name__)
