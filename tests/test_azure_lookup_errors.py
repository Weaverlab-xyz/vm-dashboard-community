"""Azure existence lookups tell "not there" from "could not ask".

``except Exception: return None`` (or ``""``) around a ``.get()`` reads every failure --
a throttle, an expired credential, a network error -- as "it does not exist". The cost is
not cosmetic:

  * ``_ensure_node_nsg_sync`` with an empty source set means "close the node". Reading the
    NSG failed -> "no group" -> "nothing to close" -> return. The allow rule stayed in
    place and the caller was told the node was closed.
  * ``_get_vm_sync`` -> None made ``api/azure.py``'s destroy probe treat an unreachable
    resource group as "the VM is not in this one", when the caller already has a
    ``probe_error`` path for exactly the case where no group could answer.

So only ``ResourceNotFoundError`` means absent; anything else propagates (the async
wrappers turn it into ``AzureError``).

Runs under pytest, or standalone:  python tests/test_azure_lookup_errors.py
"""
import os
import sys
import types
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_cfg_stub = types.ModuleType("web_dashboard.config")
_cfg_stub.settings = object()
sys.modules.setdefault("web_dashboard.config", _cfg_stub)

from web_dashboard.services import azure_service as az  # noqa: E402

if not getattr(az, "_azure_available", False):
    # Without the SDK the module never binds this name; the real class is what the code
    # catches when the SDK is installed (CI), and any class does the job here.
    class _NotFound(Exception):
        pass
    az.ResourceNotFoundError = _NotFound

_NotFoundError = az.ResourceNotFoundError


class _Throttled(RuntimeError):
    """Anything that is not 'absent': a 429, a 401, a dropped connection."""


class _Poller:
    def result(self):
        return None


class _Nsgs:
    def __init__(self, on_get):
        self.on_get, self.created = on_get, 0

    def get(self, rg, name):
        if self.created:                      # once made, it exists, as in Azure
            return SimpleNamespace(id=f"/nsg/{name}")
        return self.on_get(name)

    def begin_create_or_update(self, rg, name, body):
        self.created += 1
        return _Poller()


class _Rules:
    def __init__(self):
        self.deleted = []

    def begin_create_or_update(self, rg, nsg, name, body):
        return _Poller()

    def begin_delete(self, rg, nsg, name):
        self.deleted.append(name)
        return _Poller()


def _network(on_get):
    return SimpleNamespace(network_security_groups=_Nsgs(on_get), security_rules=_Rules())


def _patch(**fns):
    saved = {k: getattr(az, k) for k in fns}
    for k, v in fns.items():
        setattr(az, k, v)
    return saved


def _restore(saved):
    for k, v in saved.items():
        setattr(az, k, v)


def _raises(exc_type, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc_type:
        return True
    return False


def _raise(exc):
    def _f(*_a, **_k):
        raise exc
    return _f


# -- _get_vm_sync -----------------------------------------------------------------------

def _compute(get):
    vms = SimpleNamespace(get=get, instance_view=lambda rg, name: SimpleNamespace(statuses=[]))
    return SimpleNamespace(virtual_machines=vms)


def test_get_vm_absent_is_none():
    saved = _patch(_get_compute=lambda c, s: _compute(_raise(_NotFoundError("gone"))),
                   _get_network=lambda c, s: SimpleNamespace())
    try:
        assert az._get_vm_sync(None, "sub", "rg", "vm1") is None
    finally:
        _restore(saved)


def test_get_vm_other_failure_propagates_rather_than_reading_as_absent():
    saved = _patch(_get_compute=lambda c, s: _compute(_raise(_Throttled("429"))),
                   _get_network=lambda c, s: SimpleNamespace())
    try:
        assert _raises(_Throttled, az._get_vm_sync, None, "sub", "rg", "vm1")
    finally:
        _restore(saved)


# -- _ensure_node_nsg_sync --------------------------------------------------------------

def test_node_close_on_an_absent_nsg_is_a_noop():
    net = _network(_raise(_NotFoundError("no nsg")))
    saved = _patch(_get_network=lambda c, s: net)
    try:
        out = az._ensure_node_nsg_sync(None, "sub", "rg", "eastus", "n1", [443], [])
    finally:
        _restore(saved)
    assert out["opened"] is False and out["created"] is False
    assert net.network_security_groups.created == 0, "closing must not create the group"


def test_node_close_does_not_report_closed_when_the_read_failed():
    net = _network(_raise(_Throttled("429")))
    saved = _patch(_get_network=lambda c, s: net)
    try:
        assert _raises(_Throttled, az._ensure_node_nsg_sync,
                       None, "sub", "rg", "eastus", "n1", [443], [])
    finally:
        _restore(saved)
    assert net.security_rules.deleted == [] and net.network_security_groups.created == 0


def test_node_open_creates_only_a_group_that_is_absent():
    net = _network(_raise(_NotFoundError("no nsg")))
    saved = _patch(_get_network=lambda c, s: net)
    try:
        out = az._ensure_node_nsg_sync(None, "sub", "rg", "eastus", "n1", [443], ["1.2.3.4/32"])
    finally:
        _restore(saved)
    assert out["created"] is True and net.network_security_groups.created == 1

    # A failed read must not be answered with a PUT over a group that may exist.
    net = _network(_raise(_Throttled("429")))
    saved = _patch(_get_network=lambda c, s: net)
    try:
        assert _raises(_Throttled, az._ensure_node_nsg_sync,
                       None, "sub", "rg", "eastus", "n1", [443], ["1.2.3.4/32"])
    finally:
        _restore(saved)
    assert net.network_security_groups.created == 0


# -- _find_node_nsg_id_sync / _ensure_ot_zone_nsg_sync ----------------------------------

def test_find_nsg_id_absent_is_blank_and_other_failure_propagates():
    saved = _patch(_get_network=lambda c, s: _network(_raise(_NotFoundError("x"))))
    try:
        assert az._find_node_nsg_id_sync(None, "sub", "rg", "n1") == ""
    finally:
        _restore(saved)
    saved = _patch(_get_network=lambda c, s: _network(_raise(_Throttled("429"))))
    try:
        assert _raises(_Throttled, az._find_node_nsg_id_sync, None, "sub", "rg", "n1")
    finally:
        _restore(saved)
    saved = _patch(_get_network=lambda c, s: _network(lambda n: SimpleNamespace(id="/nsg/n1")))
    try:
        assert az._find_node_nsg_id_sync(None, "sub", "rg", "n1") == "/nsg/n1"
    finally:
        _restore(saved)


def test_ot_zone_nsg_is_not_recreated_over_a_failed_read():
    net = _network(_raise(_Throttled("429")))
    saved = _patch(_get_network=lambda c, s: net)
    try:
        assert _raises(_Throttled, az._ensure_ot_zone_nsg_sync,
                       None, "sub", "rg", "eastus", "zone-l3", [])
    finally:
        _restore(saved)
    assert net.network_security_groups.created == 0


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL {fn.__name__}: {exc!r}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
