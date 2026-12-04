"""``ps_api_service.grant_required_features`` — the one-grant Password Safe setup.

The operator gives the API identity's group *User Accounts Management*; the dashboard
grants the rest. What matters here: it writes only what is missing, it matches features by
NAME (a name the tenant does not list is reported, never guessed), and a refusal from
Password Safe comes back as the list still missing rather than as an exception.

Reuses the fake client from test_ps_api_credentials.py. Runs under pytest, or standalone:
python tests/test_ps_grant_features.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_ps_api_credentials import FakeClient, FakeResponse, _install, _run, ps  # noqa: E402

FULL = 4


def _perm_catalog(names):
    return [{"PermissionID": 100 + i, "Name": n} for i, n in enumerate(names)]


def _client(*, held=(), catalog=None):
    catalog = _perm_catalog(catalog if catalog is not None else ps.REQUIRED_FEATURES)
    return _install(FakeClient(
        pages={"UserGroups": [[{"GroupID": 7, "Name": "API Users"}]]},
        flat={"Permissions": catalog,
              "AccessLevels": [{"AccessLevelID": 1, "Name": "Read"},
                               {"AccessLevelID": FULL, "Name": "Full Control"}],
              "UserGroups/7/Permissions": [
                  {"PermissionID": p["PermissionID"], "AccessLevelID": FULL}
                  for p in catalog if p["Name"] in held]}))


def _grants(client):
    return [j for p, j in client.posts if p == "UserGroups/7/Permissions"]


def test_grants_every_missing_feature_in_one_call():
    client = _client()
    out = _run(ps.grant_required_features("api users"))
    assert out["granted"] == list(ps.REQUIRED_FEATURES)
    assert out["error"] == "" and out["unmatched"] == []
    (body,) = _grants(client)
    assert len(body) == len(ps.REQUIRED_FEATURES)
    assert {row["AccessLevelID"] for row in body} == {FULL}


def test_second_press_writes_nothing():
    client = _client(held=ps.REQUIRED_FEATURES)
    out = _run(ps.grant_required_features("7"))
    assert out["granted"] == [] and out["already"] == list(ps.REQUIRED_FEATURES)
    assert _grants(client) == []


def test_a_feature_the_tenant_does_not_list_is_reported_not_guessed():
    names = [n for n in ps.REQUIRED_FEATURES if n != "Password Safe Role Management"]
    client = _client(catalog=names)
    out = _run(ps.grant_required_features("API Users"))
    assert out["unmatched"] == ["Password Safe Role Management"]
    assert len(_grants(client)[0]) == len(names)


def test_a_refusal_lists_what_is_still_missing():
    client = _client()
    real_post = client.post

    async def refuse(path, json=None, data=None, headers=None):
        if path == "UserGroups/7/Permissions":
            client.posts.append((path, json))
            return FakeResponse(403, {"error": "denied"})
        return await real_post(path, json=json, data=data, headers=headers)

    client.post = refuse
    out = _run(ps.grant_required_features("API Users"))
    assert out["granted"] == []
    assert "403" in out["error"]
    assert out["missing"] == list(ps.REQUIRED_FEATURES)
    assert len(_grants(client)) == 1


def test_unknown_group_is_an_error():
    _client()
    try:
        _run(ps.grant_required_features("nobody"))
    except ps.PSApiError as exc:
        assert "nobody" in str(exc)
    else:
        raise AssertionError("expected PSApiError")


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
