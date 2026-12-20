"""HashiCorp Vault as a secrets backend the dashboard writes to (services/vault_service),
preview.

The mock below keeps state and answers the way a real Vault 2.2.2 did during development:
a KV v2 write with ``options.cas`` that does not match the current version is a 400
"check-and-set parameter did not match the current version"; LIST on ``<mount>/metadata/``
returns ``data.keys`` with folders ending in "/", and 404 with an empty error list when
there is nothing; DELETE on ``metadata/`` is 204 whether or not the secret exists; a write
outside the policy is 403 "1 error occurred: permission denied". What these pin:

- a dashboard secret is ``<secrets_vault_path>/<key>`` with one field, ``value``;
- a write never replaces a secret holding other fields, or one whose latest version was
  deleted, but does replace one in the dashboard's own shape (an adapter paired again);
- every KV v2 write is check-and-set, so a change made in Vault meanwhile is refused;
- an edit with ``#field`` changes that field only; a whole-secret edit takes a JSON object;
- delete removes every version, refuses a ``#field`` ref on a secret with other fields,
  and treats a missing secret as deleted;
- list follows folders under the path, and an empty path is an empty list;
- the migration refuses to move the Vault sign-in secrets into Vault, and Vault is a
  storage backend, migration target and Windows-password store only with the preview on.

Run: python tests/test_vault_writes.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="vault-w-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-vault-write-tests")

import httpx  # noqa: E402

from web_dashboard.database import Base, engine  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import secrets_backend_service as sbs  # noqa: E402
from web_dashboard.services import vault_service as vs  # noqa: E402

Base.metadata.create_all(bind=engine)

ADDR = "https://vault.example.com:8200"
TOKEN = "hvs.dashboard-token"
READ_ONLY = "hvs.read-only"

_MOUNTS = {"secret": "2", "kv1": "1", "dbcreds": None}
_DENIED = "1 error occurred:\n\t* permission denied\n\n"


class _Vault:
    """KV state: ``kv[(mount, rest)] = {"versions": [data, ...], "deleted": bool}``.
    The token ``READ_ONLY`` may read and list but not write or delete."""

    def __init__(self):
        self.kv = {}
        self.calls = []

    def seed(self, path, data, *, deleted=False):
        mount, rest = path.split("/", 1)
        self.kv[(mount, rest)] = {"versions": [dict(data)], "deleted": deleted}

    def get(self, path):
        mount, rest = path.split("/", 1)
        entry = self.kv.get((mount, rest))
        return None if entry is None else entry["versions"][-1]

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        path = req.url.path[4:]
        tok = req.headers.get("X-Vault-Token")
        if tok not in (TOKEN, READ_ONLY):
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path.startswith("sys/internal/ui/mounts/"):
            full = path[len("sys/internal/ui/mounts/"):]
            for mount, ver in _MOUNTS.items():
                if full == mount or full.startswith(mount + "/"):
                    return httpx.Response(200, json={"data": {
                        "path": mount + "/", "type": "kv" if ver else "database",
                        "options": {"version": ver} if ver else None}})
            return httpx.Response(403, json={"errors": ["permission denied"]})
        mount, _, tail = path.partition("/")
        ver = _MOUNTS.get(mount)
        if ver is None:
            raise AssertionError(f"the dashboard called {path}")
        writing = req.method in ("POST", "PUT", "DELETE")
        if writing and tok == READ_ONLY:
            return httpx.Response(403, json={"errors": [_DENIED]})
        if req.method == "LIST":
            folder = tail[len("metadata/"):] if ver == "2" else tail
            folder = folder.strip("/")
            keys = set()
            for (m, rest) in self.kv:
                if m != mount:
                    continue
                if folder and not rest.startswith(folder + "/"):
                    continue
                sub = rest[len(folder) + 1:] if folder else rest
                head, sep, _ = sub.partition("/")
                keys.add(head + "/" if sep else head)
            if not keys:
                return httpx.Response(404, json={"errors": []})
            return httpx.Response(200, json={"data": {"keys": sorted(keys)}})
        if ver == "2":
            kind, _, rest = tail.partition("/")
        else:
            kind, rest = "data", tail
        entry = self.kv.get((mount, rest))
        if req.method == "GET":
            if entry is None:
                return httpx.Response(404, json={"errors": []})
            if ver == "1":
                return httpx.Response(200, json={"data": entry["versions"][-1]})
            n = len(entry["versions"])
            if entry["deleted"]:
                return httpx.Response(404, json={"data": {"data": None, "metadata": {
                    "deletion_time": "2026-12-19T21:34:47.1Z", "version": n}}})
            return httpx.Response(200, json={"data": {"data": entry["versions"][-1],
                                                      "metadata": {"version": n}}})
        if req.method == "POST":
            assert kind == "data", path
            body = json.loads(req.content)
            if ver == "2":
                cas = (body.get("options") or {}).get("cas")
                current = len(entry["versions"]) if entry else 0
                if cas is not None and cas != current:
                    return httpx.Response(400, json={"errors": [
                        "check-and-set parameter did not match the current version"]})
                data = body["data"]
            else:
                assert "options" not in body
                data = body
            if entry is None:
                self.kv[(mount, rest)] = {"versions": [data], "deleted": False}
            else:
                entry["versions"].append(data)
                entry["deleted"] = False
            return httpx.Response(200 if ver == "2" else 204, json={} if ver == "2" else None)
        if req.method == "DELETE":
            assert kind == ("metadata" if ver == "2" else "data"), path
            self.kv.pop((mount, rest), None)
            return httpx.Response(204)
        raise AssertionError(f"unexpected {req.method} {path}")


def _install(v=None, **cfg):
    v = v or _Vault()
    vs.transport = httpx.MockTransport(v)
    base = {"vault_enabled": "1", "vault_addr": ADDR, "vault_auth_mode": "token",
            "vault_token": TOKEN, "vault_namespace": "", "vault_ca_cert": "",
            "secrets_vault_path": "secret/dashboard"}
    base.update(cfg)
    config_service.set_many(base)
    vs.reset()
    return v


def _uninstall():
    vs.transport = None
    config_service.set("vault_enabled", "0")
    vs.reset()


def _refuses(fn, text, exc=vs.VaultError):
    try:
        fn()
    except exc as e:
        assert text in str(e), f"{text!r} not in {e!s}"
        return str(e)
    raise AssertionError(f"expected a refusal mentioning {text!r}")


def _as_admin(api):
    orig = api._require_admin
    api._require_admin = lambda request: "tester"
    return orig


# ── writing ───────────────────────────────────────────────────────────────────

def test_a_write_is_one_field_under_the_path_and_resolves_back():
    v = _install()
    try:
        ref = sbs.write_sync("vault", "portainer-adapter-pat", "first")
        assert ref == "secret/dashboard/portainer-adapter-pat#value"
        assert sbs.ref_for("vault", "portainer-adapter-pat") == ref
        assert v.get("secret/dashboard/portainer-adapter-pat") == {"value": "first"}
        post = next(c for c in v.calls if c.method == "POST")
        assert json.loads(post.content) == {"data": {"value": "first"}, "options": {"cas": 0}}
        assert config_service.resolve_reference(f"vault://{ref}") == "first"
        # The same value again is a no-op, so a half-finished migration can be re-run.
        before = len(v.calls)
        assert sbs.write_sync("vault", "portainer-adapter-pat", "first") == ref
        assert all(c.method != "POST" for c in v.calls[before:])
        # A new value replaces it, at the version read: an adapter paired again.
        sbs.write_sync("vault", "portainer-adapter-pat", "second")
        assert v.get("secret/dashboard/portainer-adapter-pat") == {"value": "second"}
        assert json.loads(v.calls[-1].content)["options"] == {"cas": 1}
        assert len(v.kv[("secret", "dashboard/portainer-adapter-pat")]["versions"]) == 2
        # A nested key and another path for new secrets.
        config_service.set("secrets_vault_path", "/kv1/apps/")
        vs.reset()
        assert sbs.write_sync("vault", "team/db", "x") == "kv1/apps/team/db#value"
        assert v.get("kv1/apps/team/db") == {"value": "x"}
    finally:
        _uninstall()


def test_a_write_never_replaces_someone_elses_secret():
    v = _install()
    v.seed("secret/dashboard/shared", {"username": "app", "password": "p"})
    v.seed("secret/dashboard/gone", {"value": "old"}, deleted=True)
    try:
        msg = _refuses(lambda: vs.write("shared", "x"), "with other fields (password, username)")
        assert "does not overwrite a secret it did not write" in msg
        _refuses(lambda: vs.write("gone", "x"), "latest version deleted")
        assert v.get("secret/dashboard/shared")["password"] == "p"
        assert v.get("secret/dashboard/gone") == {"value": "old"}
        for bad in ("", "a/../b", "a b"):
            _refuses(lambda: vs.write(bad, "x"), "A secret name may hold only")
        config_service.set("secrets_vault_path", "dbcreds/creds")
        vs.reset()
        _refuses(lambda: vs.write("x", "x"), "not a KV store")
    finally:
        _uninstall()


def test_a_change_in_vault_meanwhile_is_refused_not_lost():
    v = _install()
    try:
        vs.write("k", "one")
        real = v.__call__

        def racing(req):
            # Someone writes the secret in Vault between the dashboard's read and write.
            if req.method == "POST":
                v.kv[("secret", "dashboard/k")]["versions"].append({"value": "theirs"})
            return real(req)
        vs.transport = httpx.MockTransport(racing)
        _refuses(lambda: vs.write("k", "two"), "changed in Vault while the dashboard was")
        _refuses(lambda: vs.update("secret/dashboard/k#value", "two"),
                 "changed in Vault after the dashboard read it")
        assert v.get("secret/dashboard/k") == {"value": "theirs"}
    finally:
        _uninstall()


def test_a_write_outside_the_policy_names_the_capability():
    v = _install(vault_token=READ_ONLY)
    v.seed("secret/dashboard/k", {"value": "v"})
    try:
        msg = _refuses(lambda: vs.write("new", "x"), "HTTP 403")
        assert "create and update on secret/data/dashboard/new" in msg
        msg = _refuses(lambda: vs.delete("secret/dashboard/k"), "HTTP 403")
        assert "delete on secret/metadata/dashboard/k" in msg
        config_service.set("secrets_vault_path", "kv1/apps")
        vs.reset()
        msg = _refuses(lambda: vs.write("new", "x"), "create and update on kv1/apps/new")
    finally:
        _uninstall()


def test_the_path_for_new_secrets_is_checked():
    _install()
    try:
        assert vs.valid_base_path(" /secret/dashboard/ ") == "secret/dashboard"
        _refuses(lambda: vs.valid_base_path(""), "is blank")
        _refuses(lambda: vs.valid_base_path("secret/../sys"), "may hold only")
        config_service.set("secrets_vault_path", "")
        assert vs.base_path() == "secret/dashboard"
        config_service.set("vault_enabled", "0")
        _refuses(lambda: vs.write("k", "v"), "turned off")
        _refuses(lambda: vs.list_secrets(), "turned off")
    finally:
        _uninstall()


# ── editing, deleting, listing ───────────────────────────────────────────────

def test_an_edit_changes_a_field_or_the_whole_secret():
    v = _install()
    v.seed("secret/dashboard/db", {"username": "app", "password": "old"})
    v.seed("kv1/legacy", {"pw": "old"})
    try:
        assert sbs.update_sync("vault", "secret/dashboard/db#password", "new") == \
            "secret/dashboard/db#password"
        assert v.get("secret/dashboard/db") == {"username": "app", "password": "new"}
        assert json.loads(v.calls[-1].content)["options"] == {"cas": 1}
        sbs.update_sync_validated("vault", "secret/dashboard/db", '{"username": "u2"}')
        assert v.get("secret/dashboard/db") == {"username": "u2"}
        for bad in ('"just a string"', "[1, 2]", "not json"):
            _refuses(lambda: vs.update("secret/dashboard/db", bad), "JSON object of fields")
        vs.update("kv1/legacy#pw", "new")
        assert v.get("kv1/legacy") == {"pw": "new"}
        _refuses(lambda: vs.update("secret/dashboard/missing#x", "v"), "no secret at")
    finally:
        _uninstall()


def test_delete_removes_every_version_but_not_other_fields():
    v = _install()
    v.seed("secret/dashboard/one", {"value": "v"})
    v.seed("secret/dashboard/many", {"value": "v", "other": "keep"})
    v.seed("secret/dashboard/gone", {"value": "v"}, deleted=True)
    v.seed("kv1/apps/x", {"value": "v"})
    try:
        sbs.delete_sync("vault", "secret/dashboard/one#value")
        assert v.get("secret/dashboard/one") is None
        assert [c.url.path for c in v.calls if c.method == "DELETE"] == \
            ["/v1/secret/metadata/dashboard/one"]
        msg = _refuses(lambda: vs.delete("secret/dashboard/many#value"),
                       "holds other fields besides 'value'")
        assert v.get("secret/dashboard/many") is not None, msg
        vs.delete("secret/dashboard/many")              # the whole secret, on purpose
        assert v.get("secret/dashboard/many") is None
        vs.delete("secret/dashboard/gone#value")        # soft-deleted: still removed
        assert v.get("secret/dashboard/gone") is None
        before = len(v.calls)
        vs.delete("secret/dashboard/never")             # already gone: nothing to do
        assert all(c.method != "DELETE" for c in v.calls[before:])
        vs.delete("kv1/apps/x")
        assert [c.url.path for c in v.calls if c.method == "DELETE"][-1] == "/v1/kv1/apps/x"
    finally:
        _uninstall()


def test_list_follows_folders_under_the_path():
    v = _install()
    for p in ("secret/dashboard/a", "secret/dashboard/team/b", "secret/dashboard/team/deep/c",
              "secret/other/x"):
        v.seed(p, {"value": "v"})
    try:
        items = sbs.list_sync("vault")
        assert [(i["name"], i["ref"]) for i in items] == [
            ("a", "secret/dashboard/a"), ("team/b", "secret/dashboard/team/b"),
            ("team/deep/c", "secret/dashboard/team/deep/c")]
        lists = [c for c in v.calls if c.method == "LIST"]
        assert lists[0].url.path == "/v1/secret/metadata/dashboard/"
        # Each listed ref reads back as the whole secret.
        assert json.loads(sbs.read_sync("vault", items[0]["ref"])) == {"value": "v"}
        config_service.set("secrets_vault_path", "secret/empty")
        vs.reset()
        assert sbs.list_sync("vault") == []
        config_service.set("secrets_vault_path", "kv1")       # a mount on its own
        vs.reset()
        v.seed("kv1/top", {"value": "v"})
        assert [(i["name"], i["ref"]) for i in sbs.list_sync("vault")] == [("top", "kv1/top")]
        _install(v, vault_token="hvs.bad")
        _refuses(lambda: sbs.list_sync("vault"), "HTTP 403")
    finally:
        _uninstall()


def test_list_stops_at_its_limits():
    v = _install()
    for i in range(5):
        v.seed(f"secret/dashboard/s{i}", {"value": "v"})
    v.seed("secret/dashboard/1/2/3/4/5/6/7/too-deep", {"value": "v"})
    orig = vs._LIST_MAX
    try:
        assert all("too-deep" not in i["name"] for i in vs.list_secrets())
        vs._LIST_MAX = 3
        assert len(vs.list_secrets()) == 3
    finally:
        vs._LIST_MAX = orig
        _uninstall()


def test_list_refusals_name_the_capability():
    def answer(status):
        def handler(req):
            if "/ui/mounts/" in req.url.path:
                return httpx.Response(200, json={"data": {"path": "secret/", "type": "kv",
                                                          "options": {"version": "2"}}})
            return httpx.Response(status, json={"errors": ["no"]})
        return handler
    _install()
    try:
        vs.transport = httpx.MockTransport(answer(403))
        _refuses(lambda: vs.list_secrets(), "needs list on secret/metadata/dashboard")
        vs.transport = httpx.MockTransport(answer(500))
        vs.reset()
        _refuses(lambda: vs.list_secrets(), "HTTP 500")
        vs.transport = httpx.MockTransport(answer(500))
        vs.reset()
        _refuses(lambda: vs.write("k", "v"), "HTTP 500")
        _refuses(lambda: vs.delete("secret/dashboard/k"), "HTTP 500")
    finally:
        _uninstall()


def test_delete_and_write_failures_other_than_403():
    v = _install()
    v.seed("secret/dashboard/k", {"value": "v"})
    real = v.__call__

    def broken(req):
        if req.method in ("POST", "DELETE"):
            return httpx.Response(503, json={"errors": ["Vault is sealed"]})
        return real(req)
    vs.transport = httpx.MockTransport(broken)
    try:
        _refuses(lambda: vs.delete("secret/dashboard/k"), "sealed")
        _refuses(lambda: vs.write("new", "v"), "sealed")
    finally:
        _uninstall()


# ── the API and the other places that pick a store ───────────────────────────

def test_vault_is_offered_as_a_backend_only_with_the_preview_on():
    from fastapi import HTTPException
    from web_dashboard.api import secrets as api
    orig = _as_admin(api)
    _install()
    try:
        assert "vault" in api._EXTERNAL_BACKENDS
        assert any(b["id"] == "vault" for b in asyncio.run(api.list_backends(None)))
        config_service.set("vault_enabled", "0")
        assert all(b["id"] != "vault" for b in asyncio.run(api.list_backends(None)))
        try:
            asyncio.run(api.migrate_secrets(api.MigratePayload(target_backend="vault"), None))
        except HTTPException as e:
            assert e.status_code == 400 and "turned off" in e.detail
        else:
            raise AssertionError("migration into Vault ran with the preview off")
    finally:
        api._require_admin = orig
        _uninstall()


def test_the_path_for_new_secrets_is_saved_with_the_backend():
    from fastapi import HTTPException
    from web_dashboard.api import secrets as api
    orig = _as_admin(api)
    _install()
    try:
        asyncio.run(api.update_backend_config(api.BackendConfigPayload(
            backend="vault", secrets_vault_path="/team/kv/dash/"), None))
        assert config_service.get("secrets_backend") == "vault"
        assert config_service.get("secrets_vault_path") == "team/kv/dash"
        got = asyncio.run(api.get_backend_config(None))
        assert got["secrets_vault_path"] == "team/kv/dash"
        try:
            asyncio.run(api.update_backend_config(api.BackendConfigPayload(
                backend="vault", secrets_vault_path="a b"), None))
        except HTTPException as e:
            assert e.status_code == 400 and "may hold only" in e.detail
        else:
            raise AssertionError("a bad Vault path was saved")
    finally:
        config_service.set_many({"secrets_backend": "database",
                                 "secrets_vault_path": "secret/dashboard"})
        api._require_admin = orig
        _uninstall()


def test_migration_moves_secrets_but_not_the_key_to_vault():
    from web_dashboard.api import secrets as api
    from web_dashboard.services import secret_hygiene
    orig = _as_admin(api)
    v = _install()
    keys = [k for k, _ in secret_hygiene.SECRET_REGISTRY]
    plain = next(k for k in keys if k not in ("vault_token", "vault_approle_secret_id"))
    config_service.set(plain, "plain-value")
    try:
        out = asyncio.run(api.migrate_secrets(api.MigratePayload(target_backend="vault"), None))
        assert {"key": plain, "ref": f"secret/dashboard/{plain}#value"}.items() <= \
            next(m for m in out["migrated"] if m["key"] == plain).items()
        assert config_service.get_raw(plain) == f"vault://secret/dashboard/{plain}#value"
        assert v.get(f"secret/dashboard/{plain}") == {"value": "plain-value"}
        assert config_service.get(plain) == "plain-value"
        boot = {s["key"]: s for s in out["skipped"] if s.get("bootstrap")}
        assert "vault_token" in boot and "vault_approle_secret_id" in boot
        assert "vault reads this to authenticate" in boot["vault_token"]["reason"]
        assert config_service.get_raw("vault_token") == TOKEN
        assert not out["errors"]
    finally:
        config_service.set_many({plain: "", "secrets_backend": "database"})
        api._require_admin = orig
        _uninstall()


def test_windows_admin_passwords_can_go_to_vault():
    from web_dashboard.services import windows_admin_secret as was
    _install()
    try:
        assert "vault" in was._EXTERNAL_BACKENDS
        assert was._vault_configured() is True
        config_service.set("vault_token", "")
        assert was._vault_configured() is False
        config_service.set_many({"vault_token": TOKEN, "vault_enabled": "0"})
        assert was._vault_configured() is False
    finally:
        _uninstall()


def test_the_backend_is_wired_for_writes():
    for table, fn in (("_WRITE_FN", sbs.write_vault), ("_LIST_FN", sbs.list_vault),
                      ("_DELETE_FN", sbs.delete_vault), ("_UPDATE_FN", sbs.update_vault),
                      ("_REF_FN", sbs._vault_ref)):
        assert getattr(sbs, table)["vault"] is fn, table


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
