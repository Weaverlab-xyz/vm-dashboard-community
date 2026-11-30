"""Broad ``except`` handlers that swallow an error without a trace may not grow.

A handler that catches ``Exception`` (or is bare) and neither logs, re-raises, nor even
looks at the exception turns every failure into the same quiet value. Against a cloud API
that is the dangerous kind: ``except Exception: return None`` on a VM lookup reads as
"the VM does not exist" on a throttle, an expired credential or a network blip, and a
caller that then deletes, recreates or skips a step acts on a fact that was never true.
(``azure_service._get_vm_sync`` and ``_ensure_node_nsg_sync`` did exactly this: the second
reported "nothing to close" on a failed read, leaving an inbound rule open.)

Most of the ~300 existing ones are best-effort reads where "unknown" really is the right
answer, so this is a ratchet, not a ban: ``scripts/ci/silent_except_baseline.json`` records
how many each file has, and a file may not exceed its count. A new one is either

  * narrowed to the exception that means what the handler says (``ResourceNotFoundError``,
    ``KeyError``, ``ValueError`` ...), or logs / re-raises, or
  * marked ``# silent-ok: <why this error carries no information>`` on the ``except``
    line, which the reason makes a reviewable decision rather than an accident.

The count must also match exactly in the other direction: fixing one without lowering the
baseline fails here, so the headroom cannot be spent on a new one later. Lower it with

    python tests/test_silent_except_ratchet.py --update

What counts as silent: a handler for ``Exception`` / ``BaseException`` / bare ``except``
whose body has no ``raise``, no logging or ``print`` call, and does not reference the bound
exception name. Pure AST: nothing here imports the application.

Run: python tests/test_silent_except_ratchet.py   (or under pytest)
"""
import ast
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SRC = os.path.join(_ROOT, "web_dashboard")
_BASELINE = os.path.join(_ROOT, "scripts", "ci", "silent_except_baseline.json")
_MARKER = "silent-ok"
_LOG_CALLS = {"debug", "info", "warning", "warn", "error", "exception", "critical", "log",
              "print_exc", "format_exc", "print"}


def _is_broad(handler):
    t = handler.type
    if t is None:
        return True
    names = list(t.elts) if isinstance(t, ast.Tuple) else [t]
    return any(isinstance(n, ast.Name) and n.id in ("Exception", "BaseException")
               for n in names)


def _is_silent(handler):
    for node in ast.walk(ast.Module(body=handler.body, type_ignores=[])):
        if isinstance(node, ast.Raise):
            return False
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in _LOG_CALLS:
                return False
        if handler.name and isinstance(node, ast.Name) and node.id == handler.name:
            return False
    return True


def silent_handlers(source):
    """Line numbers of the silent broad handlers in ``source`` not marked silent-ok."""
    lines = source.splitlines()
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ExceptHandler) and _is_broad(node) and _is_silent(node):
            if _MARKER in lines[node.lineno - 1]:
                continue
            out.append(node.lineno)
    return sorted(out)


def count_by_file():
    counts = {}
    for dirpath, dirnames, filenames in os.walk(_SRC):
        dirnames[:] = [d for d in dirnames if d != "__pycache__"]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8") as fh:
                try:
                    n = len(silent_handlers(fh.read()))
                except SyntaxError:
                    continue
            if n:
                counts[os.path.relpath(path, _ROOT).replace("\\", "/")] = n
    return dict(sorted(counts.items()))


def _baseline():
    with open(_BASELINE, encoding="utf-8") as fh:
        return json.load(fh)


def test_no_file_gains_a_silent_broad_handler():
    base, now = _baseline(), count_by_file()
    grew = {f: (base.get(f, 0), n) for f, n in now.items() if n > base.get(f, 0)}
    assert not grew, (
        "New `except Exception` handler(s) that swallow the error with no log, raise or "
        "use of it (file: baseline -> now): "
        f"{grew}. Narrow the exception to the one that means what the handler assumes, "
        "log it, or mark the line `# silent-ok: <reason>`.")


def test_the_baseline_is_tight():
    base, now = _baseline(), count_by_file()
    stale = {f: (c, now.get(f, 0)) for f, c in base.items() if now.get(f, 0) < c}
    assert not stale, (
        "Fewer silent handlers than the baseline allows (file: baseline -> now): "
        f"{stale}. Good -- lower it so the headroom cannot be reused: "
        "python tests/test_silent_except_ratchet.py --update")


def test_the_scanner_sees_a_silent_handler():
    src = (
        "def f():\n"
        "    try:\n        x()\n    except Exception:\n        return None\n"
        "    try:\n        x()\n    except:\n        pass\n"
        "    try:\n        x()\n    except (KeyError, Exception):\n        y = 1\n")
    assert silent_handlers(src) == [4, 8, 12]


def test_the_scanner_ignores_what_is_not_silent():
    src = (
        "import logging\nlog = logging.getLogger('x')\n"
        "def f():\n"
        "    try:\n        x()\n    except ValueError:\n        return None\n"   # narrow
        "    try:\n        x()\n    except Exception:\n        raise\n"           # re-raise
        "    try:\n        x()\n    except Exception:\n        log.debug('no')\n"  # logged
        "    try:\n        x()\n    except Exception as e:\n        return str(e)\n"  # uses it
        "    try:\n        x()\n    except Exception:  # silent-ok: probe only\n        pass\n")
    assert silent_handlers(src) == []


def _update():
    now = count_by_file()
    with open(_BASELINE, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(now, fh, indent=2)
        fh.write("\n")
    print(f"baseline rewritten: {sum(now.values())} handlers in {len(now)} files")


if __name__ == "__main__":
    if "--update" in sys.argv:
        _update()
        sys.exit(0)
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
