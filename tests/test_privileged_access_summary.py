"""The Privileged access summary strip.

Source-level: the strip reads nothing itself, each section fills its own cell after it has
read, "standing" is each section's own rule, and an unread section says Not read instead
of "no findings". Its behaviour in a browser is checked by the page test.

Run: python tests/test_privileged_access_summary.py   (or under pytest)
"""
import os

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PA = os.path.join(_ROOT, "web_dashboard", "templates", "privileged_access")


def _src(name):
    with open(os.path.join(_PA, name), encoding="utf-8") as fh:
        return fh.read()


def test_the_strip_is_on_the_page_and_reads_nothing():
    page, strip = _src("index.html"), _src("_summary.html")
    assert '{% from "privileged_access/_summary.html" import summary with context %}' in page
    assert page.index("{{ summary() }}") < page.index("{% if entra_governance_enabled %}")
    for verb in ("API.", "fetch("):
        assert verb not in strip, verb
    assert "Alpine.store('paSummary'" in strip and "'Not read'" in strip


def test_each_section_fills_its_cell_and_links_to_its_anchor():
    for name, key, anchor in (("index.html", "'entra:' + d.id", "pa-entra"),
                              ("_aws.html", "'aws'", "pa-aws"),
                              ("_gcp.html", "'gcp'", "pa-gcp"),
                              ("_entitle.html", "'entitle'", "pa-entitle")):
        src = _src(name)
        assert f"Alpine.store('paSummary').set({key}" in src, name
        assert f'id="{anchor}"' in src and f"anchor: '{anchor}'" in src, name


def test_standing_is_each_sections_own_rule_and_null_when_unread():
    entra = _src("index.html")
    # As the permanent-privilege finding counts them.
    assert ("a.privileged === true && a.permanent\n"
            "              && a.assignment_type !== 'Activated' && !(a.entitle || []).length") in entra
    assert "standing: active.state === 'ok'" in entra and "      : null," in entra
    assert "standing: ok ? this.data.users.filter(u => !u.entitle)" in _src("_aws.html")
    assert "members.items.filter(m => m.standing)" in _src("_gcp.html")
    assert "standing: null" in _src("_entitle.html"), "Entitle's grants are never standing"
    strip = _src("_summary.html")
    assert "Array.isArray(e.standing) && !!r && r.state === 'ok'" in strip, \
        "no risky count without a read section and a read Entitle"
    assert "{% if entitle_privileged_enabled %}" in strip


def test_an_entra_directory_list_failure_is_a_cell_too():
    entra = _src("index.html")
    assert "set('entra', { label: 'Entra ID', anchor: 'pa-entra',\n          state: 'error'" in entra


if __name__ == "__main__":
    import sys
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception:
            failures += 1
            print(f"FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
