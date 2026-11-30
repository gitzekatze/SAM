#!/usr/bin/env python3
"""Says which tests did not run, from the skip log `make test` and CI collect
($SAM_SKIP_LOG, one line per skipped test: "test: reason").

    python3 scripts/skips.py [LOG]
    python3 scripts/skips.py LOG --job NAME    (CI: Markdown for the job summary)
    python3 scripts/skips.py --record DIR NAME SKIPLOG TESTLOG...
    python3 scripts/skips.py --every-job DIR   (CI: the final check over all jobs)
    python3 scripts/skips.py --self-test

With --job, the tests that said "not here" are compared with the list for
that job in tests/expected-not-here.toml. A test missing from the list, or a
listed test that gives another reason than the agreed one, fails the job: a
proof that stopped running on a CI machine would otherwise pass without
anyone seeing it (verification audit 2026-11-19). A listed test that ran
after all is only named, so the list can be shortened.

A test that does not run on one machine must run on another. --record
writes what one job saw into DIR/NAME/: its skip log (skips.log) and the
tests that passed there without a line in that log (passed.txt), read from
the test runs' own output, whose lines `test NAME ... ok` name each passed
test as the skip log does. --every-job reads every job's record and fails
when a test did not run in some job and passed in no job, unless the list
`no-ci-machine` in tests/expected-not-here.toml names it with its reason.
A job named in that file whose record is missing fails the check too: what
cannot be read cannot be counted as proven. CI creates each skip log empty
before the tests, so with --job or --record a missing log means it was
deleted: the job's check fails and its record is incomplete. Each record is
read from DIR/record-NAME/NAME/, the folder its own artifact unpacks to.
"""
import pathlib
import re
import shutil
import sys
import tempfile
import tomllib
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED = ROOT / "tests" / "expected-not-here.toml"
# The section of tests no CI machine can run; every other section is a job.
NOWHERE = "no-ci-machine"
PASSED = re.compile(r"^test (\S+) \.\.\. ok$")
# A test's name and its result are written one after the other, but text
# written straight to stderr (past the harness's capture) by any test running
# at the same time can land between them; the result then stands alone on a
# later line (the same reading as scripts/flaky-check.py). Such a test waits
# until another test's line or an ENDS_WAIT line, and counts as passed only
# when every lone result word it saw meanwhile was ok: a lone FAILED or
# ignored wins over a stray ok (failing closed) and never passes.
RESULT_LINE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)")
STARTED = re.compile(r"^test (\S+) \.\.\.(?: |$)")
ALONE = re.compile(r"^(ok|FAILED|ignored)(?:, .*)?$")
# The summary, a new program, cargo's lines for a program that ended early,
# and the failures section (its captured output may hold lines like `ok`).
ENDS_WAIT = re.compile(
    r"^test result: |^\s*Running |^\s*Doc-tests |^error: test failed|^\s*process didn't exit successfully|^failures:$"
)


def entries(lines):
    """[(test, reason)] from the log's lines."""
    out = []
    for line in lines:
        test, sep, reason = line.partition(": ")
        out.append((test.strip(), reason.strip()) if sep else (line.strip(), ""))
    return out


def agreed(test, reason, expected):
    """Whether a "not here" is the one agreed for this test: the list names
    the test and the start of its reason, so another "not here" added to
    the same test is not agreed."""
    want = expected.get(test)
    return isinstance(want, dict) and reason.startswith("not here: " + want.get("reason", "\0"))


def judge(lines, expected, log_found=True):
    """(Markdown lines, whether the job passes) for one job's skip log."""
    seen = Counter(entries(lines))
    md, ok = ["### Tests that did not run on this machine", ""], True
    if not seen:
        md.append("Every test ran." if log_found else
                  "**No skip log was found.** CI creates it empty before the tests, so it was deleted, "
                  "and nothing says which tests did not run here.")
        ok = log_found
    else:
        md += ["| Test | Why | Agreed |", "|---|---|---|"]
    for (test, reason), n in sorted(seen.items()):
        agreed_here = agreed(test, reason, expected)
        ok &= agreed_here
        times = f" ({n}×)" if n > 1 else ""
        md.append(f"| `{test}`{times} | {reason} | {'yes' if agreed_here else '**no**'} |")
    ran = sorted(set(expected) - {t for t, _ in seen})
    if ran:
        md += ["", "Ran here although listed as not here (the list in "
               "tests/expected-not-here.toml can lose them):"]
        md += [f"- `{t}`" for t in ran]
    if not ok:
        md += ["", "**A test did not run that should have.** Either the machine "
               "lacks something it had before (fix the job), or the test really "
               "cannot run here: then add it with the reason to "
               "tests/expected-not-here.toml, which needs the owner. A listed "
               "test that gives another reason than the agreed one counts as "
               "not on the list."]
    return md, ok


def passed_tests(test_logs, skipped):
    """The tests the logs show as passed (`test NAME ... ok`), less those in
    the skip log: they passed without checking anything."""
    out = set()
    for log in test_logs:
        waiting = word = None
        for line in log.splitlines() + [None]:
            line = "test result: " if line is None else line.rstrip()
            if waiting and (STARTED.match(line) or ENDS_WAIT.match(line)):
                if word == "ok":
                    out.add(waiting)
                waiting = word = None
            if m := PASSED.match(line):
                out.add(m.group(1))
            elif RESULT_LINE.match(line):
                continue
            elif m := STARTED.match(line):
                waiting = m.group(1)
            elif waiting and (m := ALONE.match(line)):
                word = word or "ok" if m.group(1) == "ok" else m.group(1)
    return sorted(out - skipped)


def record(out_dir, job, skip_log, test_logs):
    """--record: writes out_dir/job/skips.log and passed.txt."""
    d = pathlib.Path(out_dir) / job
    d.mkdir(parents=True, exist_ok=True)
    skip_log = pathlib.Path(skip_log)
    if not skip_log.is_file():
        # CI creates it empty before the tests: missing, it was deleted.
        print(f"{job}: no skip log at {skip_log}; the record is incomplete")
        return None
    lines = [l for l in skip_log.read_text().splitlines() if l.strip()]
    (d / "skips.log").write_text("".join(l + "\n" for l in lines))
    missing = [x for x in test_logs if not pathlib.Path(x).is_file()]
    if missing:
        # No passed.txt: an incomplete record, which every-test-ran
        # counts as missing (fail closed).
        print(f"{job}: no test output at {', '.join(map(str, missing))}; the record has no passed tests")
        return None
    logs = [pathlib.Path(x).read_text(errors="replace") for x in test_logs]
    passed = passed_tests(logs, {t for t, _ in entries(lines)})
    (d / "passed.txt").write_text("".join(t + "\n" for t in passed))
    return passed


def every_job(records, jobs, nowhere):
    """(Markdown lines, whether every test ran somewhere). `records` is
    {job: (skip lines, passed tests)} for the jobs whose record could be
    read, `jobs` every job that must have one."""
    md, ok = ["### Every test ran in some job", ""], True
    for job in sorted(set(jobs) - set(records)):
        ok = False
        md.append(f"- **The record of the job `{job}` is missing**, so its tests cannot be counted.")
    passed = set().union(*(set(p) for _, p in records.values())) if records else set()
    where = {}
    for job, (lines, _) in sorted(records.items()):
        for test, reason in entries(lines):
            where.setdefault(test, {}).setdefault(job, reason)
    never = sorted(t for t in where if t not in passed and t not in nowhere)
    listed = sorted(t for t in where if t not in passed and t in nowhere)
    if never:
        ok = False
        md += ["", "**These tests did not run in any job:**", "", "| Test | Did not run in | Why |", "|---|---|---|"]
        for t in never:
            md += [f"| `{t}` | {job} | {reason} |" for job, reason in sorted(where[t].items())]
        md += ["", "Run each in a job that can, or, when no CI machine can, list it with "
               f"its reason under [{NOWHERE}] in tests/expected-not-here.toml, which needs the owner."]
    if listed:
        md += ["", "Listed as running on no CI machine:"] + [f"- `{t}`: {nowhere[t]['why']}" for t in listed]
    if ok:
        md.append(f"Every test that did not run in one job passed in another ({len(where)} such tests).")
    return md, ok


def read_records(d, jobs):
    """{job: (skip lines, passed tests)} for each job with a whole record."""
    out = {}
    for job in jobs:
        folder = pathlib.Path(d) / f"record-{job}" / job
        s, p = folder / "skips.log", folder / "passed.txt"
        if s.is_file() and p.is_file():
            out[job] = ([l for l in s.read_text().splitlines() if l.strip()],
                        [l.strip() for l in p.read_text().splitlines() if l.strip()])
    return out


def self_test():
    exp = {"a": {"reason": "no pasta", "why": "pasta too old"}}
    cases = [
        ("nothing skipped", [], True),
        ("an agreed not here", ["a: not here: no pasta"], True),
        ("an agreed not here, with more after the agreed start", ["a: not here: no pasta with --splice-only"], True),
        ("the same twice (two runs)", ["a: not here: no pasta"] * 2, True),
        ("a new not here", ["b: not here: no pasta"], False),
        ("an agreed test, but skipped", ["a: no bubblewrap"], False),
        ("a listed test, another not-here reason", ["a: not here: no Wayland security contexts"], False),
        ("a listed test, an agreed and another not-here reason", ["a: not here: no pasta", "a: not here: other"], False),
        ("a line without a reason", ["a"], False),
    ]
    bad = 0
    for name, lines, want in cases:
        md, ok = judge(lines, exp)
        if ok != want:
            bad += 1
            print(f"WRONG {name}: {ok}\n" + "\n".join(md))
    md, _ = judge([], exp)
    if not any("`a`" in line for line in md):
        bad += 1
        print("WRONG a listed test that ran is not named")
    nowhere = {"c": {"why": "needs a sound card"}}
    jobs = ["one", "two"]
    every = [
        ("skipped in one, passed in the other",
         {"one": (["a: not here: no pasta"], ["b"]), "two": ([], ["a", "b"])}, {}, True),
        ("skipped everywhere", {"one": (["a: not here: no pasta"], ["b"]), "two": (["a: not here: x"], ["b"])}, {}, False),
        ("skipped everywhere, listed for no CI machine",
         {"one": (["c: not here: no sound"], []), "two": (["c: not here: no sound"], [])}, nowhere, True),
        ("a job's record missing", {"one": ([], ["a"])}, {}, False),
        ("passed only where it also said not here (not counted)",
         {"one": (["a: not here: no pasta"], []), "two": ([], ["b"])}, {}, False),
    ]
    for name, records, nw, want in every:
        md, ok = every_job(records, jobs, nw)
        if ok != want:
            bad += 1
            print(f"WRONG every job, {name}: {ok}\n" + "\n".join(md))
    with tempfile.TemporaryDirectory() as d:
        log = pathlib.Path(d) / "skips.log"
        log.write_text("a: not here: no pasta\n")
        tests = pathlib.Path(d) / "tests.log"
        tests.write_text("running 3 tests\ntest a ... ok\ntest m::b ... ok\ntest c ... FAILED\n"
                         "test d ... ignored\ntest result: FAILED.\n")
        empty = pathlib.Path(d) / "empty.log"
        empty.write_text("")
        # "a" said not here in job one: there it passed without checking.
        one = record(pathlib.Path(d) / "rec" / "record-one", "one", log, [tests])
        out = record(pathlib.Path(d) / "rec" / "record-two", "two", empty, [tests])
        recs = read_records(pathlib.Path(d) / "rec", ["one", "two", "three"])
        if one != ["m::b"] or out != ["a", "m::b"] or set(recs) != {"one", "two"} \
                or recs["one"][0] != ["a: not here: no pasta"]:
            bad += 1
            print(f"WRONG the record: passed {out}, records {recs}")
        # Stray stderr text (the test's own or a neighbour's) between a
        # test's name and its result (seen in CI). Only e, g and z (whose
        # result ends its log) passed: a
        # waiting test never takes an `ok` after another test's line, after
        # the end of a program, in the failures section, after a lone FAILED
        # or ignored; a lone FAILED or ignored wins over a stray ok, and a result on
        # the test's own line ends its wait.
        tests.write_text(
            "test e ... stray text\nmore of it\nok\n"
            "test f ... from f\ntest g ... ok\nok\n"
            "test x ... FAILED\nok\ntest y ... from y\nFAILED\nok\ntest k ... from k\nok\nFAILED\n"
            "test i ... ignored\nok\ntest j ... from j\nignored, needs a desktop\nok\n"
            "test w ... from w\nok\nignored\n"
            "test s ... from s\ntest result: ok.\nok\n"
            "test r ... from r\n     Running tests/b.rs (target/debug/deps/b-0123456789abcdef)\nok\n"
            "test t ... from t\n   Doc-tests sam_core\nok\n"
            "test h ... from h\nerror: test failed\nok\n"
            "test p ... from p\n  process didn't exit successfully (signal: 11, SIGSEGV)\nok\n"
            "test q ... from q\n\nfailures:\n\n---- q stdout ----\nok\n"
        )
        last = pathlib.Path(d) / "last.log"
        last.write_text("test z ... from z\nok\n")
        spread = record(pathlib.Path(d) / "rec" / "record-spread", "spread", empty, [tests, last])
        shutil.rmtree(pathlib.Path(d) / "rec" / "record-spread")
        if spread != ["e", "g", "z"]:
            bad += 1
            print(f"WRONG a result after stray output: passed {spread}")
        if record(pathlib.Path(d) / "rec" / "record-three", "three", log, [pathlib.Path(d) / "no-output.log"]) \
                is not None or "three" in read_records(pathlib.Path(d) / "rec", ["three"]):
            bad += 1
            print("WRONG a record without the tests' output counts as whole")
        # A skip log deleted by the tests: the record is incomplete.
        if record(pathlib.Path(d) / "rec" / "record-four", "four", pathlib.Path(d) / "deleted.log", [tests]) \
                is not None or "four" in read_records(pathlib.Path(d) / "rec", ["four"]):
            bad += 1
            print("WRONG a record without its skip log counts as whole")
        shutil.rmtree(pathlib.Path(d) / "rec" / "record-two")
        if every_job(read_records(pathlib.Path(d) / "rec", ["one", "two"]), ["one", "two"], {})[1]:
            bad += 1
            print("WRONG a missing record passes")
    md, ok = judge([], exp, log_found=False)
    if ok or not any("No skip log" in line for line in md):
        bad += 1
        print("WRONG a missing skip log passes a job's check, or reads as if every test ran")
    jobs = tomllib.loads(EXPECTED.read_text())
    if not all(isinstance(v, dict) and all(
            isinstance(e, dict) and set(e) == ({"why"} if k == NOWHERE else {"reason", "why"})
            and all(isinstance(x, str) and x for x in e.values())
            for e in v.values()) for k, v in jobs.items()) or NOWHERE not in jobs:
        bad += 1
        print("WRONG tests/expected-not-here.toml: every entry needs its agreed reason and why, "
              f"and the list [{NOWHERE}] its why")
    total = len(cases) + len(every) + 6
    print(f"{total - bad} of {total} cases right")
    sys.exit(1 if bad else 0)


def main():
    args = sys.argv[1:]
    if args[:1] == ["--self-test"]:
        self_test()
    if args[:1] == ["--record"]:
        if len(args) < 4:
            sys.exit("usage: skips.py --record DIR NAME SKIPLOG TESTLOG...")
        passed = record(args[1], args[2], args[3], args[4:])
        if passed is not None:
            print(f"{args[2]}: {len(passed)} tests passed here without a line in the skip log")
        return
    if args[:1] == ["--every-job"]:
        lists = tomllib.loads(EXPECTED.read_text())
        jobs = [k for k in lists if k != NOWHERE]
        md, ok = every_job(read_records(args[1], jobs), jobs, lists.get(NOWHERE, {}))
        print("\n".join(md))
        sys.exit(0 if ok else 1)
    job = args[args.index("--job") + 1] if "--job" in args else None
    rest = [a for i, a in enumerate(args) if a != "--job" and (i == 0 or args[i - 1] != "--job")]
    path = pathlib.Path(rest[0]) if rest else ROOT / "target" / "test-skips.log"
    lines = [line for line in path.read_text().splitlines() if line.strip()] if path.exists() else []
    if job:
        jobs = tomllib.loads(EXPECTED.read_text())
        if job not in jobs:
            print(f"no list for the job {job!r} in {EXPECTED.relative_to(ROOT)}")
            sys.exit(1)
        md, ok = judge(lines, jobs[job], path.exists())
        print("\n".join(md))
        sys.exit(0 if ok else 1)
    if not lines:
        print("Every test ran." if path.exists() else f"No skip log at {path}, so no test said it did not run.")
        sys.exit(0)
    print(f"{len(lines)} tests did not run here (they pass without checking anything):")
    for line, n in sorted(Counter(lines).items()):
        print(f"  {line}" + (f"  ({n}×)" if n > 1 else ""))
    print("CI runs them with SAM_REQUIRE_SANDBOX=1, where a test that cannot run fails.")


if __name__ == "__main__":
    main()
