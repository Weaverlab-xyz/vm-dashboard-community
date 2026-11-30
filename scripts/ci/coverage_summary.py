#!/usr/bin/env python3
"""Combine the data files `COVERAGE=1 scripts/ci/run_tests.sh` wrote, and report.

Writes coverage.xml, coverage.json and a text report into the data directory, then
prints the least-covered modules under web_dashboard/services and web_dashboard/api.
A ratchet, not a target: scripts/ci/coverage_baseline.json holds the total line coverage
the suite last reached, and the run fails if it falls more than `tolerance` points below
it. Raising coverage never fails; lock a higher floor in with --update-baseline and commit
the file. While `total` is null (nothing recorded yet) the run only reports, and says what
to commit. It also exits non-zero when there is nothing to combine (the run produced no
data), so an empty report is loud.

Usage: python scripts/ci/coverage_summary.py [DIR] [--top N] [--update-baseline]
  DIR  the data directory (default .coverage-data, the run_tests.sh default)
"""
import argparse
import json
import os
import subprocess
import sys

SECTIONS = ("web_dashboard/services/", "web_dashboard/api/")
BASELINE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "coverage_baseline.json")


def cov(*args, **kw):
    return subprocess.run([sys.executable, "-m", "coverage", *args], **kw)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", nargs="?", default=".coverage-data")
    ap.add_argument("--top", type=int, default=25)
    ap.add_argument("--update-baseline", action="store_true",
                    help="record this run's total as the new floor (it only ever raises it)")
    a = ap.parse_args()

    d = os.path.abspath(a.dir)
    data = os.path.join(d, ".coverage")
    names = os.listdir(d) if os.path.isdir(d) else []
    if not any(f.startswith(".coverage.") for f in names):
        print(f"::error::no coverage data files in {d}; was the run started with COVERAGE=1?")
        return 1

    if cov("combine", "--keep", f"--data-file={data}", d).returncode != 0:
        return 1
    with open(os.path.join(d, "report.txt"), "w") as fh:
        cov("report", f"--data-file={data}", "--skip-empty", stdout=fh)
    cov("xml", f"--data-file={data}", "-o", os.path.join(d, "coverage.xml"), "-q")
    js = os.path.join(d, "coverage.json")
    cov("json", f"--data-file={data}", "-o", js, "-q")

    with open(js) as fh:
        j = json.load(fh)
    print(f"TOTAL line coverage of web_dashboard: {j['totals']['percent_covered']:.1f}%")
    for sec in SECTIONS:
        rows = []
        for name, f in j["files"].items():
            n = name.replace("\\", "/")
            s = f["summary"]
            if sec in n and s["num_statements"] >= 20:
                rows.append((s["percent_covered"], s["missing_lines"], n))
        rows.sort()
        print(f"\nLeast covered under {sec} (files with >= 20 statements):")
        print(f"{'cover':>7} {'missed':>7}  file")
        for pct, miss, n in rows[: a.top]:
            print(f"{pct:6.1f}% {miss:7d}  {n}")
    return ratchet(round(j["totals"]["percent_covered"], 2), a.update_baseline)


def ratchet(total: float, update: bool) -> int:
    with open(BASELINE) as fh:
        base = json.load(fh)
    floor, tol = base.get("total"), float(base.get("tolerance", 0.5))
    print()
    if update:
        if floor is None or total > floor:
            base["total"] = total
            with open(BASELINE, "w") as fh:
                json.dump(base, fh, indent=2)
                fh.write("\n")
            print(f"Baseline set to {total:.2f}% in scripts/ci/coverage_baseline.json; commit it.")
        else:
            print(f"Baseline stays at {floor:.2f}% (this run: {total:.2f}%).")
        return 0
    if floor is None:
        print(f"::notice::No coverage baseline recorded; this run is {total:.2f}%. Run "
              "coverage_summary.py --update-baseline against this data (or set `total` in "
              "scripts/ci/coverage_baseline.json) and commit it to turn the ratchet on.")
        return 0
    if total < floor - tol:
        print(f"::error::Line coverage fell to {total:.2f}%, below the {floor:.2f}% baseline "
              f"(tolerance {tol} points). Add tests for what changed, or if the drop is "
              "deliberate, lower `total` in scripts/ci/coverage_baseline.json in the same PR.")
        return 1
    note = " Raise the floor with --update-baseline." if total > floor + tol else ""
    print(f"Coverage {total:.2f}% holds the {floor:.2f}% baseline.{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
