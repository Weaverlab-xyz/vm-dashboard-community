#!/usr/bin/env python3
"""Move line ranges of a big service module into a new sibling module, mechanically.

    python scripts/split_module.py SRC NEW RANGES HEADER [--stdlib=re,time,...] [--direct=Name,...] [--apply]

      SRC     the module to take code out of, e.g. web_dashboard/services/azure_service.py, or a
              package's __init__.py (runners/agent/dashboard_agent/__init__.py), in which case
              the new module binds the package itself as `_az`
      NEW     the module to create, e.g. web_dashboard/services/azure_run_command.py
      RANGES  START-END[,START-END...]: 1-based inclusive source lines (a whole banner section
              through the end of its last definition; the tool will not guess boundaries)
      HEADER  the new module's docstring, or @FILE to read it from a file
      --stdlib  stdlib modules the moved code uses, which the new file imports for itself
      --direct  non-stdlib names read at def time (annotations) that the new file imports itself
      --apply   write the files; without it this only reports what it would do (a dry run)

Why a tool and not a hand edit. A large module is a pile of functions that call shared helpers,
and tests patch those helpers on the module (`azure_service._get_compute = fake`). Moving a
function changes where each name inside it resolves, so the rule is strict:

  * a name the moved code USES but does not define (a helper, the logger, AzureError, an SDK
    class imported under the source's `try:`, a constant) lives in the source module. It is
    rewritten to `_az.NAME`, and `_az` (the source module) is bound at the BOTTOM of the new
    file. That is a lookup at CALL time, so a test that patches the helper on the source still
    reaches the moved code. `from .source import NAME` would bind the real one at import time
    and silently stop the patch from reaching it.
  * the new file imports its own stdlib modules. If a test patches one of them ON THE SOURCE
    (test_azure_run_command used to do `az.asyncio = ...`), that test has to follow the code.
    Check this before applying: `grep -rn "<source alias>\\.<stdlib name>" tests`.
  * if the moved code ever BINDS a name that is also a global of the source (a parameter called
    `logger`), the tool stops rather than guess which one a use means.
  * the source gets a re-export in place of the block, so every old `source.NAME`, private
    names included, still resolves and is the same object.

Before moving anything, measure what tests reach into: names they SET on the module (patch or
assign, including imported ones such as `asyncio`) are the ones that must stay or be followed.
Pick sections with no inbound references from the rest of the module and no patched names, and
run the tests that touch the module before and after: it is the only thing that proves a move
changed nothing. tests/test_service_split.py pins the invariants (every name re-exported
as the same object, either module importable first, no import-time binding of a shared name, a
patch on the source reaching moved code); add the new module to its _SPLITS.
"""
import ast
import builtins
import os
import sys


def _parse_args(argv):
    positional = [a for a in argv if not a.startswith("--")]
    stdlib = []
    for a in argv:
        if a.startswith("--stdlib="):
            stdlib = [x for x in a.split("=", 1)[1].split(",") if x]
    if len(positional) != 4:
        sys.exit(__doc__)
    src, new, ranges, header = positional
    spans = [tuple(int(x) for x in r.split("-")) for r in ranges.split(",")]
    if header.startswith("@"):
        with open(header[1:], encoding="utf-8") as fh:
            header = fh.read()
    return src, new, spans, header, stdlib, "--apply" in argv


def _top_level_names(stmts):
    """Names bound at module level, including inside top-level try/if (SDK imports)."""
    out = set()
    for n in stmts:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, ast.Assign):
            out |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            out.add(n.target.id)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.Try):
            out |= _top_level_names(n.body + n.orelse + n.finalbody)
            for h in n.handlers:
                out |= _top_level_names(h.body)
        elif isinstance(n, ast.If):
            out |= _top_level_names(n.body + n.orelse)
    return out


def _locally_bound(tree):
    """Names bound anywhere inside the block, as (bound, imported).

    `bound` is parameters, loop targets, `as` names, assignments and nested defs. `imported` is
    names bound ONLY by an import statement (a function-local `import time`), kept apart
    because that is a different case: it can be the very same module the source imports at the
    top, which is not ambiguous, whereas a parameter called `logger` is."""
    bound, imported = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            bound.add(n.id)
        elif isinstance(n, ast.arg):
            bound.add(n.arg)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            imported |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(n.name)
    return bound, imported - bound


def _uncovered_loads(tree):
    """Names read somewhere that no enclosing function imports for itself.

    A function that does its own `import time` needs nothing from the file's top; one that just
    says `time.sleep(...)` relies on a module-level name, which the new file must then provide."""
    uncovered = set()

    def visit(node, covered):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local = {(a.asname or a.name).split(".")[0] for n in ast.walk(child)
                         if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
                visit(child, covered | local)
            else:
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load) \
                        and child.id not in covered:
                    uncovered.add(child.id)
                visit(child, covered)

    visit(tree, set())
    return uncovered


def _import_time_names(tree, lazy_annotations=False):
    """Names read when the module is IMPORTED, not when a function runs.

    That is every module-level statement plus, for each def, the parts Python evaluates as it is
    defined (decorators, defaults, annotations, class bases), but not its body. A shared name read
    here cannot be written `_az.NAME`: `_az` is bound LAST in the new file, so it would not exist
    yet and the import would fail."""
    names = set()

    def loads(node):
        for n in ast.walk(node):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                names.add(n.id)

    def visit(stmts):
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for d in st.decorator_list:
                    loads(d)
                a = st.args
                for d in a.defaults + [x for x in a.kw_defaults if x is not None]:
                    loads(d)
                # Under `from __future__ import annotations` (which the new file then repeats)
                # an annotation is a string nobody evaluates, so it reads nothing at import.
                if not lazy_annotations:
                    for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                        if arg.annotation is not None:
                            loads(arg.annotation)
                    if st.returns is not None:
                        loads(st.returns)
            elif isinstance(st, ast.ClassDef):
                for d in st.decorator_list + st.bases + [k.value for k in st.keywords]:
                    loads(d)
                visit(st.body)
            else:
                loads(st)

    visit(tree.body)
    return names


def main():
    src_path, new_path, spans, header, stdlib, apply = _parse_args(sys.argv[1:])
    with open(src_path, encoding="utf-8", newline="") as fh:
        raw = fh.read()
    crlf = "\r\n" in raw
    lines = raw.replace("\r\n", "\n").split("\n")

    # Two blank lines between ranges, as between any top-level blocks: a range ends on its last
    # definition and the next one starts on its own, so joined as they are they would sit one
    # blank line apart (or none).
    moved_lines = []
    for a, b in spans:
        chunk = lines[a - 1:b]
        while chunk and not chunk[0].strip():
            chunk = chunk[1:]
        while chunk and not chunk[-1].strip():
            chunk = chunk[:-1]
        if moved_lines:
            moved_lines.extend(["", ""])
        moved_lines.extend(chunk)
    moved_lines.append("")
    moved = "\n".join(moved_lines)
    tree = ast.parse(moved)

    local_defs = _top_level_names(tree.body)
    bound, imported = _locally_bound(tree)
    src_tree = ast.parse("\n".join(lines))
    src_names = _top_level_names(src_tree.body)
    loads = [n for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)]
    used = {n.id for n in loads}
    # Plus the attributes every module has (`__file__`, `__name__` …): the new file has its
    # own, and as a sibling in the same package its `__file__` points at the same directory.
    builtin_names = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__",
                                          "__spec__", "__loader__"}

    # A function-local `import time` of a module the source ALSO imports plainly at the top
    # (`import time`) is the same module either way, so it is not ambiguous. The new file
    # imports it at the top too, which also covers a function that relies on the global with
    # no local import of its own. Any other import that shadows a source global still stops.
    src_plain = {n_.asname or n_.name for st in src_tree.body if isinstance(st, ast.Import)
                 for n_ in st.names if "." not in n_.name and n_.asname is None}
    benign = {u for u in imported if u in src_plain}      # same module as the source's top import
    needs_top = benign & _uncovered_loads(tree)           # ...but only if something relies on it
    # The same for a package sibling: a function-local `from . import cloud_db_adapter_service`
    # where the source also has `from . import (cloud_db_adapter_service, ...)` at the top.
    # The new file is in the same package, so the local import still finds the same module.
    # Only when every use is covered by such a local import, though: the top-level import the
    # tool writes is a plain `import X`, which is wrong for a sibling module.
    src_rel = {n_.asname or n_.name for st in src_tree.body
               if isinstance(st, ast.ImportFrom) and st.level == 1 and st.module is None
               for n_ in st.names}
    loc_rel = {n_.asname or n_.name for st in ast.walk(tree)
               if isinstance(st, ast.ImportFrom) and st.level == 1 and st.module is None
               for n_ in st.names}
    benign_rel = {u for u in imported if u in src_rel and u in loc_rel}
    if benign_rel & _uncovered_loads(tree):
        sys.exit("STOP: a sibling module is imported locally in one function and used without "
                 f"that import in another: {sorted(benign_rel & _uncovered_loads(tree))}. Import it "
                 "locally there too, or remove the local imports so it is reached as _az.NAME.")
    benign |= benign_rel
    auto_std = {u for u in used if u in needs_top and u not in local_defs}
    std = set(stdlib) | auto_std

    shared = sorted(u for u in used if u in src_names and u not in local_defs
                    and u not in std and u not in builtin_names
                    and u not in bound and u not in imported)
    collisions = sorted(u for u in used if u in src_names
                        and (u in bound or (u in imported and u not in benign))
                        and u not in local_defs and u not in std)
    unresolved = sorted(u for u in used if u not in src_names and u not in local_defs
                        and u not in builtin_names and u not in std
                        and u not in bound and u not in imported)

    # Names the source took from the standard library with `from typing import Optional` or
    # `from datetime import datetime`: import them in the new file too, rather than reaching for
    # them through the source. Nothing useful can patch them, and an annotation such as
    # `Optional[str]` is evaluated when the function is DEFINED, before `_az` is bound.
    # `--direct=CloudDatabase,Session` does the same for names that are NOT stdlib (an ORM class
    # used in an annotation): the new file repeats the source's own `from ... import` for them.
    direct = set()
    for a in sys.argv:
        if a.startswith("--direct="):
            direct = {x for x in a.split("=", 1)[1].split(",") if x}
    std_from = {}
    for st in src_tree.body:
        if isinstance(st, ast.ImportFrom) and st.module:
            is_std = st.level == 0 and st.module.split(".")[0] in sys.stdlib_module_names
            for al in st.names:
                if is_std or (al.asname or al.name) in direct:
                    std_from[al.asname or al.name] = ("." * st.level + st.module, al.name, al.asname)
    reimport = sorted(u for u in shared if u in std_from)
    shared = [u for u in shared if u not in std_from]
    # The source's own `from __future__ import annotations` (the remote agent has one): the moved
    # code was written for annotations that are never evaluated, so the new file gets the same line.
    lazy = any(isinstance(st, ast.ImportFrom) and st.module == "__future__"
               and any(a.name == "annotations" for a in st.names) for st in src_tree.body)
    at_import = sorted(set(shared) & _import_time_names(tree, lazy))

    print(f"moved: {sum(b - a + 1 for a, b in spans)} lines | defines {len(local_defs)} names")
    print("shared names (rewritten to _az.NAME):", shared)
    print("stdlib imports in the new module   :", sorted(std & used))
    if reimport:
        print("stdlib from-imports re-imported    :", reimport)
    if std - used:
        print("note: --stdlib names the block never uses:", sorted(std - used))
    if "_az" in bound | imported | local_defs:
        # The new file's alias for the source module. A local called `_az` (cloud_database_service
        # kept an Azure settings dict under that name) would shadow it and make every
        # `_az.NAME` in that function an UnboundLocalError. Rename the local first.
        sys.exit("STOP: the block binds a name `_az`, which the new module uses for the source module")
    if collisions:
        sys.exit(f"STOP: the block binds a name that is ALSO a global of the source: {collisions}")
    if unresolved:
        sys.exit(f"STOP: names used but found nowhere (a stdlib module for --stdlib?): {unresolved}")
    if at_import:
        sys.exit("STOP: shared names are read when a def or class is created (an annotation, default, "
                 f"decorator or base): {at_import}. `_az` does not exist yet at that point; give the "
                 "new file a direct import of each, or move the thing that defines them too.")

    # The pyright ratchet (scripts/ci/pyright_ratchet.py) keys its baseline by FILE. A baselined
    # finding that sits in the moved block turns into a NEW finding in the new file and fails CI
    # (the baseline entry under the old file goes stale). The tool cannot tell which findings are in
    # the block, since the baseline has no line numbers, so it says when the source has any.
    baseline_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ci", "pyright_baseline.json")
    if os.path.exists(baseline_path):
        import json
        with open(baseline_path, encoding="utf-8") as fh:
            recorded = json.load(fh)
        rel_src = os.path.relpath(src_path).replace("\\", "/")
        held = {k: n for k, n in recorded.items() if k.split("|", 1)[0] == rel_src}
        if held:
            print(f"NOTE: scripts/ci/pyright_baseline.json records {sum(held.values())} finding(s) under "
                  f"{rel_src}. If any sit in the moved block they will fail CI as NEW findings in the new "
                  "file: move those entries to it (the ratchet keys by file). Messages:")
            for k, n in sorted(held.items()):
                print(f"        {n}x {k.split('|', 2)[2][:100]}")

    # A string annotation that names a source global (`secrets: "JobSecrets"`, written that way
    # because the class is defined further down the source) is not a Name load, so nothing above
    # sees it, and in the new file it would name something that does not exist there. Python never
    # evaluates it, but a type checker and ruff (F821) do: write it as `"_az.JobSecrets"`.
    ann_nodes = []
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = fn.args
            ann_nodes += [x.annotation for x in a.posonlyargs + a.args + a.kwonlyargs
                          + [a.vararg, a.kwarg] if x is not None and x.annotation is not None]
            if fn.returns is not None:
                ann_nodes.append(fn.returns)
        elif isinstance(fn, ast.AnnAssign):
            ann_nodes.append(fn.annotation)
    str_ann = sorted({(c.lineno, c.col_offset + 1, c.value) for c in ann_nodes
                      if isinstance(c, ast.Constant) and isinstance(c.value, str)
                      and c.value.isidentifier() and c.value in src_names
                      and c.value not in local_defs and c.value not in std_from})
    if str_ann:
        print("string annotations (rewritten to \"_az.NAME\"):", sorted({v for _, _, v in str_ann}))

    # rewrite shared Name loads bottom-to-top so earlier offsets stay valid
    mlines = moved.split("\n")
    edits = sorted([(n.lineno, n.col_offset, n.id) for n in loads if n.id in shared] + str_ann,
                   reverse=True)
    for lineno, col, name in edits:
        line = mlines[lineno - 1]
        # ast gives col_offset in UTF-8 BYTES; a non-ASCII character earlier on the line
        # (an em dash in a message) would put a str index past the name.
        col = len(line.encode("utf-8")[:col].decode("utf-8"))
        assert line[col:col + len(name)] == name, (lineno, col, name, line)
        mlines[lineno - 1] = line[:col] + "_az." + name + line[col + len(name):]
    body = "\n".join(mlines).rstrip("\n") + "\n"
    print(f"rewrote {len(edits)} use(s) across {len(shared)} name(s)")

    src_stem = os.path.splitext(os.path.basename(src_path))[0]
    new_stem = os.path.splitext(os.path.basename(new_path))[0]
    # A package's own __init__.py as the source (the remote agent, runners/agent/
    # dashboard_agent): `from . import __init__` would import the file AGAIN as a separate
    # module, `dashboard_agent.__init__`, with its own globals, and every patch on the
    # package would miss it. Bind the package itself; it is already in sys.modules, half
    # built, when __init__.py reaches the re-export below.
    if src_stem == "__init__":
        src_stem = os.path.basename(os.path.dirname(os.path.abspath(src_path)))
        bind = f"import {src_stem} as _az  # noqa: E402\n"
    else:
        bind = f"from . import {src_stem} as _az  # noqa: E402\n"
    from_lines = "".join(
        f"from {std_from[u][0]} import {std_from[u][1]}" + (f" as {std_from[u][2]}" if std_from[u][2] else "") + "\n"
        for u in reimport)
    # A block that reads nothing from the source needs no `_az` at all: binding it anyway
    # is an unused import (ruff F401) and a back-edge to the source for no reason.
    tail = ("\n\n# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after\n"
            "# every name above exists, is what lets either module be imported first without a\n"
            "# half-built partner (see the module docstring).\n"
            + bind) if shared or str_ann else ""
    new_src = ('"""' + header.strip() + '"""\n'
               + ("from __future__ import annotations\n\n" if lazy else "")
               + "".join(f"import {m}\n" for m in sorted(std & used)) + from_lines + "\n\n" + body
               + tail)
    names_txt = "".join(f"    {n},\n" for n in sorted(local_defs))
    pointer = (f"# ── Moved to {new_stem}.py ──\n"
               f"# Re-exported so every `{src_stem}.NAME` (private ones included) still resolves."
               + (" The\n"
                  "# code there reaches the shared helpers THROUGH this module at call time, so a test\n"
                  "# that patches one here still reaches it.\n" if shared or str_ann else
                  " The\n# code there reads nothing from this module.\n")
               + f"from .{new_stem} import (  # noqa: E402,F401\n{names_txt})\n")

    if not apply:
        print("(dry run: pass --apply to write)")
        return
    skip = set()
    for a, b in spans:
        skip.update(range(a, b + 1))
    out, inserted, after_gap = [], False, False
    for i, line in enumerate(lines, start=1):
        if i in skip:
            if not inserted:
                out.extend(pointer.rstrip("\n").split("\n"))
                inserted = True
            after_gap = True
            continue
        # A later range leaves the blank lines that stood before it AND those after it, four
        # in a row where the file has two between top-level blocks. Drop the extras.
        if after_gap and not line.strip() and len(out) >= 2 and not out[-1].strip() \
                and not out[-2].strip():
            continue
        after_gap = after_gap and not line.strip()
        out.append(line)
    text, new_text = "\n".join(out), new_src
    if crlf:
        text, new_text = text.replace("\n", "\r\n"), new_text.replace("\n", "\r\n")
    with open(src_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    with open(new_path, "w", encoding="utf-8", newline="") as fh:
        fh.write(new_text)
    print(f"applied: wrote {new_path} and updated {src_path}")
    print("next: ruff check both files; run the tests that touch the module; add the new module to")
    print("      _SPLITS in tests/test_service_split.py; refresh the silent-except baseline if")
    print("      the block held any (python tests/test_silent_except_ratchet.py --update, total unchanged).")
    print("      Tests that PATCH a moved name must patch it in the new module; tests that SCAN the")
    print("      source (grep -rn \"<source>.py\" tests) should read tests/_service_src.service_source()")
    print("      (the agent package: tests/_agent_src.agent_source()).")


if __name__ == "__main__":
    main()
