"""The PAM capability matrix names cards by id; every id must still exist.

``docs/profiles/capability-matrix.md`` is a table a person reads to answer "do we cover
X?". A card renamed or removed would leave it pointing at nothing, and nothing else would
fail, so this resolves each backticked id in the table against the two registries. It
cannot tell that a *new* card is missing from the table; the page says so.

Run: python tests/test_pam_capability_matrix.py   (or under pytest)
"""
import os
import re
import sys
import tempfile

_DB = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ.setdefault("DATABASE_URL", "sqlite:///" + _DB.replace("\\", "/"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

_DOC = os.path.join(os.path.dirname(__file__), "..", "docs", "profiles",
                    "capability-matrix.md")
_ID = re.compile(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`")


def _table_ids():
    with open(_DOC, encoding="utf-8") as fh:
        rows = [ln for ln in fh if ln.startswith("| ") and not ln.startswith("|---")]
    return [(ln.split("|")[1].strip(), cid) for ln in rows for cid in _ID.findall(ln)]


def _known():
    from web_dashboard.services import personas, pov_cards
    demo = {u.id for p in personas.all_personas() for u in p.use_cases}
    pov = {u.id for cs in pov_cards._CARDS.values() for u in cs}
    return demo, pov


def test_every_id_in_the_matrix_is_a_real_card():
    demo, pov = _known()
    missing = [(row, cid) for row, cid in _table_ids() if cid not in demo | pov]
    assert not missing, f"not a card: {missing}"


def test_demo_and_pov_columns_hold_the_right_kind_of_id():
    demo, pov = _known()
    wrong = []
    with open(_DOC, encoding="utf-8") as fh:
        for ln in fh:
            cells = ln.split("|")
            if not ln.startswith("| ") or ln.startswith("|---") or len(cells) < 6:
                continue
            wrong += [i for i in _ID.findall(cells[2]) if i not in demo]
            wrong += [i for i in _ID.findall(cells[3]) if i not in pov]
    assert not wrong, f"in the wrong column: {wrong}"


def test_the_table_is_not_empty():
    assert len(_table_ids()) > 50


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    sys.exit(1 if failures else 0)
