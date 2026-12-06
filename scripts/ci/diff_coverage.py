#!/usr/bin/env python3
"""Diff coverage: are the lines this branch adds to web_dashboard/ run by a test?

The nightly coverage job (.github/workflows/coverage.yml) measures the whole tree and
ratchets the total. That total moves slowly, and it cannot tell a pull request that the
code it adds is untested. This asks the narrower question, cheaply enough to run on every
pull request:

  1. `select BASE` prints the test files worth running: every tests/test_*.py whose text
     names a changed module by its file stem (as an import, a patch target or a string),
     plus every test file the branch itself changed. Not the whole suite: that is what
     made coverage too slow for pull requests.
  2. The caller runs those files with `COVERAGE=1 scripts/ci/run_tests.sh FILE...`.
  3. `check BASE [DIR]` combines the data and reports, per file, which ADDED statement
     lines no selected test executed. It fails when fewer than `diff_minimum` percent of
     them ran (scripts/ci/coverage_baseline.json).

MOVED LINES DO NOT COUNT. A module split moves a thousand lines that were exactly as
covered before as after; holding the move to a bar the old code never met would block
the split without making anything better tested. So an added line whose stripped text
is also a removed line somewhere in the same diff is treated as moved and left out
(each removed line excuses one added line). The price is a small undercount: a genuinely
new `return None` next to a deleted one is excused too. The split tool's `_az.NAME`
rewrites do change the text, so those few lines are counted, as they should be.

THE OPT-OUT. A commit on the branch may carry the trailer

    Coverage: none — <reason>

and the check then reports but passes. As with the docs gate, the reason is required.

Usage:
  python scripts/ci/diff_coverage.py select [BASE]         # BASE defaults to origin/main
  python scripts/ci/diff_coverage.py check  [BASE] [DIR]   # DIR defaults to .coverage-data
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "scripts" / "ci" / "coverage_baseline.json"
SCOPE = "web_dashboard/"
DEFAULT_MINIMUM = 70.0
OPTOUT_RE = re.compile(r"^Coverage: *none *(—|–|-) *\S", re.MULTILINE)
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout


def in_scope(path: str) -> bool:
    return path.startswith(SCOPE) and path.endswith(".py")


def parse_diff(diff: str) -> tuple[dict[str, dict[int, str]], Counter]:
    """Added lines per new-side file ({path: {lineno: text}}), and every removed line's
    stripped text, counted."""
    added: dict[str, dict[int, str]] = {}
    removed: Counter = Counter()
    path = None
    lineno = 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            path = target[2:] if target.startswith("b/") else None
            continue
        if line.startswith("--- ") or line.startswith("diff --git"):
            continue
        m = HUNK_RE.match(line)
        if m:
            lineno = int(m.group(1))
            continue
        if line.startswith("+") and path is not None:
            added.setdefault(path, {})[lineno] = line[1:]
            lineno += 1
        elif line.startswith("-"):
            removed[line[1:].strip()] += 1
    return added, removed


def new_lines(base: str) -> tuple[dict[str, set[int]], int]:
    """Added, not-moved line numbers per in-scope file, and how many lines were excused
    as moved. Removed lines are collected from the whole Python diff, so code that moved
    from one module to another is recognised."""
    diff = git("diff", "-U0", "--no-color", f"{base}...HEAD", "--", "*.py")
    added, removed = parse_diff(diff)
    out: dict[str, set[int]] = {}
    moved = 0
    for path, lines in added.items():
        if not in_scope(path):
            continue
        keep = set()
        for n, text in sorted(lines.items()):
            key = text.strip()
            if key and removed[key] > 0:
                removed[key] -= 1
                moved += 1
            else:
                keep.add(n)
        if keep:
            out[path] = keep
    return out, moved


def cmd_select(base: str) -> int:
    changed = [p for p in git("diff", "--name-only", f"{base}...HEAD").splitlines()]
    stems = set()
    for p in changed:
        if in_scope(p) and (ROOT / p).exists():
            stem = Path(p).stem
            stems.add(Path(p).parent.name if stem == "__init__" else stem)
    picked = {p for p in changed
              if re.fullmatch(r"tests/test_[^/]*\.py", p) and (ROOT / p).exists()}
    if stems:
        needle = re.compile(r"\b(" + "|".join(sorted(map(re.escape, stems))) + r")\b")
        for f in sorted((ROOT / "tests").glob("test_*.py")):
            if needle.search(f.read_text(encoding="utf-8", errors="replace")):
                picked.add(f"tests/{f.name}")
    for p in sorted(picked):
        print(p)
    return 0


def ranges(nums: list[int]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return out


def load_json_report(d: Path) -> dict:
    data = d / ".coverage"
    if not any(f.name.startswith(".coverage.") for f in d.glob(".coverage.*")):
        return {"files": {}}
    py = [sys.executable, "-m", "coverage"]
    subprocess.run([*py, "combine", "--keep", f"--data-file={data}", str(d)],
                   cwd=ROOT, check=True, capture_output=True)
    js = d / "diff-coverage.json"
    subprocess.run([*py, "json", f"--data-file={data}", "-o", str(js), "-q"],
                   cwd=ROOT, check=True, capture_output=True)
    return json.loads(js.read_text())


def cmd_check(base: str, d: Path) -> int:
    changed, moved = new_lines(base)
    minimum = float(json.loads(BASELINE.read_text()).get("diff_minimum", DEFAULT_MINIMUM))
    if not changed:
        print(f"diff coverage: no new lines under {SCOPE} ({moved} moved) — nothing to check.")
        return 0

    files = {k.replace("\\", "/"): v for k, v in load_json_report(d).get("files", {}).items()}
    total = hit = 0
    rows = []
    for path in sorted(changed):
        f = files.get(path)
        if f is None:
            # No selected test imported it, so coverage never saw it. Its statements
            # are unknown here; count every added non-blank, non-comment line as missed.
            src = (ROOT / path).read_text(encoding="utf-8").splitlines()
            stmts = {n for n in changed[path]
                     if n <= len(src) and src[n - 1].strip()
                     and not src[n - 1].strip().startswith("#")}
            executed: set[int] = set()
        else:
            executed = set(f["executed_lines"])
            stmts = changed[path] & (executed | set(f["missing_lines"]))
        if not stmts:
            continue
        ran = stmts & executed
        missed = sorted(stmts - ran)
        total += len(stmts)
        hit += len(ran)
        rows.append((path, len(ran), len(stmts), missed))
        for a, b in ranges(missed):
            where = f"line={a}" + (f",endLine={b}" if b != a else "")
            print(f"::warning file={path},{where}::Not run by any test that names this module")

    if total == 0:
        print(f"diff coverage: the new lines under {SCOPE} hold no statements — nothing to check.")
        return 0
    pct = 100.0 * hit / total
    print(f"\nDiff coverage: {hit}/{total} new statement lines run ({pct:.1f}%); "
          f"{moved} moved lines excluded; minimum {minimum:.0f}%.\n")
    print(f"{'ran':>5} {'new':>5}  file / lines no test ran")
    for path, r, n, missed in rows:
        print(f"{r:5d} {n:5d}  {path}")
        if missed:
            print("              " + ", ".join(f"{a}" if a == b else f"{a}-{b}"
                                               for a, b in ranges(missed)))
    if pct >= minimum:
        return 0
    messages = git("log", "--no-merges", "--format=%B", f"{base}..HEAD")
    m = OPTOUT_RE.search(messages)
    if m:
        line = messages[m.start():].splitlines()[0]
        print(f"\ndiff coverage: below the minimum, but opted out by commit trailer:\n  {line}")
        return 0
    print(f"\n::error::Diff coverage {pct:.1f}% is below {minimum:.0f}%. Add tests that run "
          "the lines listed above, or, if they cannot be tested here (a cloud SDK call "
          "with no stub, say), add a `Coverage: none — <reason>` trailer to a commit.")
    return 1


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("select", "check"):
        print(__doc__)
        return 2
    base = argv[1] if len(argv) > 1 else "origin/main"
    try:
        git("rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    except subprocess.CalledProcessError:
        print(f"::error::diff coverage: base '{base}' is not a known commit; fetch it first.")
        return 2
    if argv[0] == "select":
        return cmd_select(base)
    d = Path(argv[2] if len(argv) > 2 else ".coverage-data")
    return cmd_check(base, d if d.is_absolute() else ROOT / d)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
