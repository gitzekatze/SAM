#!/usr/bin/env python3
"""Runs SAM's test suite several times and compares each test's results.

    scripts/flaky-check.py [--runs N] [-- extra cargo test arguments]

A test that passes in one run and fails in another is *flaky*: its result
depends on timing or on other tests, not only on the code, so it gives no
reliable answer. Both flaky and failing tests make this script fail. So
does a test program that stops before its "test result" line (a crash, an
abort, a kill) and a cargo run that ends in an error without any failed
test (a build error, a crash after the last test): the per-test lines alone
would look green. The results are written to target/test-results.json
(scripts/push-summary.py reads them).

    scripts/flaky-check.py --compare FILE FILE

CI runs the suite's two passes on two machines at the same time, each with
--runs 1, and compares their results files here with the same judge() as
two runs on one machine: a test that differs between the passes is flaky,
one missing from a pass counts as a difference. It fails closed: a file
that is missing or cannot be read, a pass whose own run found a problem,
and a pass whose job did not end in success (the file `job-status` beside
the results file, written by the pass's last step) each fail the
comparison. The comparison is written to target/test-results.json.

    scripts/flaky-check.py --self-test   checks the output reading
"""
import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "target" / "test-results.json"
# The program's path in brackets: target/debug/deps/NAME-HASH (older cargo)
# or target/debug/build/PACKAGE/HASH/out/NAME-HASH (cargo 1.9x and later).
RUNNING = re.compile(r"^\s*Running (?:unittests )?(\S+) \((?:[^)]*/)?([A-Za-z0-9_]+?)-[0-9a-f]{16}\)")
RESULT = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)")
# A test's name and its result are written one after the other, but text
# written straight to stderr (past the harness's capture) by any test running
# at the same time can land between them; the result then stands alone at
# the start of a later line (`ok`, `FAILED`, `ignored, reason`).
STARTED = re.compile(r"^test (\S+) \.\.\.(?: |$)")
ALONE = re.compile(r"^(ok|FAILED|ignored)(?:, .*)?$")
# Lines after which a waiting test's result can no longer come: cargo's
# lines for a test program that ended early, and the start of the failures
# section, whose captured output may hold lines like `ok`.
ENDED = re.compile(r"^error: test failed|^\s*process didn't exit successfully|^failures:$")
DOCTESTS = re.compile(r"^\s*Doc-tests (\S+)")
SUMMARY = re.compile(r"^test result: ")


def read_output(out, status):
    """({(binary, test): result}, [problems]) from one run's output.

    A problem is a test program that started but never printed its
    "test result" line, or a non-zero exit with no failed test to explain it.
    A test whose result does not follow its name on the same line waits
    until another test's line, a summary, a new program or an ENDED line.
    It then gets the result word that stood alone on a line meanwhile; when
    stray text from another test adds a second such word, FAILED wins over
    ok or ignored (failing closed), otherwise the first one counts. With no
    such word it stays without a result (missing, as before).
    """
    results, problems, binary, open_ = {}, [], "?", None
    waiting, word = None, None

    def settle():
        nonlocal waiting, word
        if waiting and word:
            results[(binary, waiting)] = word
        waiting = word = None

    for line in out.splitlines():
        m = RUNNING.match(line) or DOCTESTS.match(line)
        if m:
            settle()
            if open_:
                problems.append(f"{open_} stopped before its test result line")
            binary = m.group(2) if m.re is RUNNING else f"doc-{m.group(1)}"
            open_ = m.group(1) if m.re is RUNNING else f"Doc-tests {m.group(1)}"
            continue
        if SUMMARY.match(line):
            settle()
            open_ = None
            continue
        m = RESULT.match(line)
        if m:
            settle()
            results[(binary, m.group(1))] = m.group(2)
            continue
        m = STARTED.match(line)
        if m:
            settle()
            waiting = m.group(1)
            continue
        if ENDED.match(line):
            settle()
            continue
        m = ALONE.match(line.rstrip()) if waiting else None
        if m:
            word = "FAILED" if m.group(1) == "FAILED" else word or m.group(1)
    settle()
    if open_:
        problems.append(f"{open_} stopped before its test result line")
    if status != 0 and "FAILED" not in results.values() and not problems:
        problems.append(f"cargo test ended with status {status} but no test failed")
    return results, problems


def one_run(extra):
    """read_output() for one full run of the suite. A sandbox test that
    cannot build its sandbox fails instead of passing (SAM_REQUIRE_SANDBOX)."""
    p = subprocess.run(
        ["cargo", "test", "--workspace", "--locked", "--no-fail-fast", *extra],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, "SAM_REQUIRE_SANDBOX": "1"},
    )
    sys.stdout.write(p.stdout)
    return read_output(p.stdout, p.returncode)


def judge(all_runs, problems):
    """(keys, flaky, failed, exit status) for the runs' results."""
    keys = sorted(set().union(*all_runs))
    flaky, failed = [], []
    for k in keys:
        seen = {r.get(k, "missing") for r in all_runs}
        if seen == {"FAILED"}:
            failed.append(k)
        elif len(seen - {"ignored"}) > 1:
            flaky.append(k)
    status = 1 if flaky or failed or problems or not keys else 0
    return keys, flaky, failed, status


RESULTS = {"ok", "FAILED", "ignored"}


def read_pass(path):
    """(results, problems, job status) of one pass's results file, written
    by --runs 1. Raises OSError or ValueError when it cannot be read."""
    path = pathlib.Path(path)
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or data.get("runs") != 1:
        raise ValueError("not the results of a single run")
    results = {}
    for t in data["tests"]:
        r = t["results"]
        if not isinstance(r, list) or len(r) != 1 or r[0] not in RESULTS:
            raise ValueError(f"an unreadable result for {t.get('path')!r}")
        results[(str(t["binary"]), str(t["path"]))] = r[0]
    problems = data["problems"]
    if not isinstance(problems, list):
        raise ValueError("an unreadable list of problems")
    job = (path.parent / "job-status").read_text().strip()
    return results, [str(p) for p in problems], job


def read_passes(files):
    """(all_runs, problems) for judge() from the passes' results files. A
    pass that cannot be read counts as a run without results plus a problem,
    so the comparison fails (fail closed)."""
    all_runs, problems = [], []
    for i, f in enumerate(files, 1):
        try:
            results, trouble, job = read_pass(f)
        except (OSError, ValueError, KeyError, TypeError) as e:
            all_runs.append({})
            problems.append(f"pass {i}: {f} cannot be read ({type(e).__name__}: {e})")
            continue
        all_runs.append(results)
        problems += [f"pass {i}: {p}" for p in trouble]
        if job != "success":
            problems.append(f"pass {i}: its job ended in {job!r}, not success")
    return all_runs, problems


def self_test():
    """Feeds made-up cargo output through read_output() and judge()."""
    head = "     Running tests/a.rs (target/debug/build/sam-core/0123456789abcdef/out/a-0123456789abcdef)\nrunning 2 tests\n"
    good = head + "test one ... ok\ntest two ... ok\ntest result: ok. 2 passed\n"
    other = good.replace("/a.rs", "/b.rs").replace("/a-", "/b-")
    # (name, output, cargo's status, number of results, the problems found
    # by their start, exit status of the whole run)
    cases = [
        ("all pass", good, 0, 2, [], 0),
        ("a test fails", head + "test one ... ok\ntest two ... FAILED\ntest result: FAILED.\n", 101, 2, [], 1),
        ("crash mid-run", head + "test one ... ok\nerror: test failed\n  process didn't exit successfully (signal: 11, SIGSEGV)\n", 101, 1, ["tests/a.rs stopped"], 1),
        ("crash, then the next program", head + "test one ... ok\n" + other, 101, 3, ["tests/a.rs stopped"], 1),
        ("crash in a run that says success", head + "test one ... ok\n", 0, 1, ["tests/a.rs stopped"], 1),
        ("error, no failed test", good, 101, 2, ["cargo test ended"], 1),
        ("build error, nothing ran", "error[E0425]: cannot find value\n", 101, 0, ["cargo test ended"], 1),
        ("nothing ran at all", "", 0, 0, [], 1),
        ("doc tests summed up", good + "   Doc-tests sam_core\nrunning 0 tests\ntest result: ok. 0 passed\n", 0, 2, [], 0),
        ("doc tests cut off", good + "   Doc-tests sam_core\nrunning 1 test\n", 0, 2, ["Doc-tests sam_core stopped"], 1),
        ("same test name in two programs", good + other, 0, 4, [], 0),
        ("older cargo layout", good.replace("build/sam-core/0123456789abcdef/out/", "deps/"), 0, 2, [], 0),
    ]
    # Stray stderr lines (the test's own or a neighbour's) between a test's
    # name and its result (seen in CI: the result alone on the next line).
    # (name, output, cargo's status, the results wanted, number of problems)
    own = "test one ... reference model, today's plan\nits next line\nok\n"
    spread = [
        ("the result after stray output", head + own + "test two ... ok\ntest result: ok. 2 passed\n", 0,
         {"one": "ok", "two": "ok"}, 0),
        ("two tests' output interleaved", head + "test one ... from one\nFAILED\ntest two ... from two\n"
         "ignored, needs a desktop\ntest result: FAILED.\n", 101, {"one": "FAILED", "two": "ignored"}, 0),
        ("another test's result comes first", head + "test one ... from one\ntest two ... ok\nok\n"
         "test result: ok. 2 passed\n", 0, {"two": "ok"}, 0),
        ("a result on the test's line, then a lone ok", head + "test one ... FAILED\nok\n"
         "test result: FAILED.\n", 101, {"one": "FAILED"}, 0),
        ("a waiting test, then a crash", head + own + "test two ... from two\nerror: test failed\nok\n", 101,
         {"one": "ok"}, 1),
        ("a waiting test, then cargo's process line", head + "test two ... from two\n"
         "  process didn't exit successfully (signal: 11, SIGSEGV)\nok\n", 101, {}, 1),
        ("a waiting test, then the summary", head + "test two ... from two\ntest result: ok. 1 passed\nok\n",
         0, {}, 0),
        ("a waiting test, then the failures section", head + "test two ... from two\n\nfailures:\n\n"
         "---- two stdout ----\nok\n\nfailures:\n    two\n\ntest result: FAILED.\n", 101, {}, 1),
        ("a waiting test, then the next program", head + "test one ... from one\n" + other[:len(head)] + "ok\n"
         "test two ... ok\ntest result: ok. 1 passed\n", 101, {"two": "ok"}, 1),
        ("a result at the very end of the output", head + "test one ... from one\nok\n", 0, {"one": "ok"}, 1),
        ("a stray ok before the real FAILED", head + "test one ... from one\nok\nFAILED\n"
         "test result: FAILED.\n", 101, {"one": "FAILED"}, 0),
    ]
    bad, total = 0, len(cases) + len(spread)
    for name, out, status, want, n_problems in spread:
        results, problems = read_output(out, status)
        got = {t: r for (_, t), r in results.items()}
        if got != want or len(problems) != n_problems:
            bad += 1
            print(f"WRONG {name}: results {got}, problems {problems}")
    for name, out, status, n_results, starts, exit_status in cases:
        results, problems = read_output(out, status)
        got = judge([results], problems)[3]
        if (len(results), len(problems), got) != (n_results, len(starts), exit_status) or not all(
            p.startswith(s) for p, s in zip(problems, starts)
        ):
            bad += 1
            print(f"WRONG {name}: {len(results)} results, problems {problems}, exit {got}")
    # Across runs: passing once and failing once is flaky, failing every time
    # is failed, and a test missing from a run counts as a difference.
    ok, fail = {("a", "t"): "ok"}, {("a", "t"): "FAILED"}
    for name, runs, want in [
        ("flaky", [ok, fail], (1, 0, 1)),
        ("failed both times", [fail, fail], (0, 1, 1)),
        ("missing in one run", [ok, {("a", "u"): "ok"}], (2, 0, 1)),
        ("ignored once", [ok, {("a", "t"): "ignored"}], (0, 0, 0)),
    ]:
        total += 1
        _, flaky, failed, got = judge(runs, [])
        if (len(flaky), len(failed), got) != want:
            bad += 1
            print(f"WRONG {name}: {len(flaky)} flaky, {len(failed)} failed, exit {got}")
    # --compare: the two passes CI runs on two machines, each written by
    # --runs 1 into its own folder with the job's status beside it. Every
    # way a pass can be missing, unreadable or failed fails the comparison.
    def one_pass(folder, tests, problems=(), job="success", runs=1):
        folder.mkdir()
        (folder / "test-results.json").write_text(json.dumps({
            "runs": runs, "problems": list(problems),
            "tests": [{"binary": "a", "test": t, "path": t, "results": [r]} for t, r in tests.items()]}))
        if job is not None:
            (folder / "job-status").write_text(job + "\n")
        return folder / "test-results.json"

    both_ok = {"t": "ok", "u": "ok"}
    # (name, pass 1 as (tests, problems, job status, runs) or a string to
    # write as the file, pass 2 likewise, (flaky, failed, problems), exit)
    passes = [
        ("both passes pass", (both_ok,), (both_ok,), (0, 0, 0), 0),
        ("one test flaky between the passes", (both_ok,), ({"t": "ok", "u": "FAILED"},), (1, 0, 0), 1),
        ("one test failed in both passes", ({"t": "FAILED", "u": "ok"},), ({"t": "FAILED", "u": "ok"},), (0, 1, 0), 1),
        ("ignored in one pass", (both_ok,), ({"t": "ok", "u": "ignored"},), (0, 0, 0), 0),
        ("a test missing in one pass", (both_ok,), ({"t": "ok"},), (1, 0, 0), 1),
        ("a pass stopped early", (both_ok, ["run 1: tests/a.rs stopped before its test result line"]),
         (both_ok,), (0, 0, 1), 1),
        ("a pass whose job failed", (both_ok,), (both_ok, (), "failure"), (0, 0, 1), 1),
        ("a pass whose job was cancelled", (both_ok, (), "cancelled"), (both_ok,), (0, 0, 1), 1),
        ("a pass without its job status", (both_ok,), (both_ok, (), None), (2, 0, 1), 1),
        ("a missing results file", None, (both_ok,), (2, 0, 1), 1),
        ("an unreadable results file", "{not json", (both_ok,), (2, 0, 1), 1),
        ("a results file of two runs", (both_ok, (), "success", 2), (both_ok,), (2, 0, 1), 1),
        ("a result word that is not one", ({"t": "ok", "u": "passed"},), (both_ok,), (2, 0, 1), 1),
        ("both files missing", None, None, (0, 0, 2), 1),
    ]
    for name, first, second, (n_flaky, n_failed, n_problems), want in passes:
        total += 1
        tmp = pathlib.Path(tempfile.mkdtemp())
        files = []
        for i, spec in enumerate((first, second), 1):
            folder = tmp / f"pass-{i}"
            if spec is None:
                files.append(folder / "test-results.json")
            elif isinstance(spec, str):
                folder.mkdir()
                (folder / "test-results.json").write_text(spec)
                (folder / "job-status").write_text("success\n")
                files.append(folder / "test-results.json")
            else:
                files.append(one_pass(folder, *spec))
        try:
            all_runs, problems = read_passes(files)
            _, flaky, failed, got = judge(all_runs, problems)
            found = (len(flaky), len(failed), len(problems), got)
        except Exception as e:  # noqa: BLE001 - a crash is a wrong answer here
            found = f"a crash: {type(e).__name__}: {e}"
        if found != (n_flaky, n_failed, n_problems, want):
            bad += 1
            print(f"WRONG --compare, {name}: (flaky, failed, problems, exit) {found}")
    # The whole --compare, through main(): its exit status and the file it
    # writes for the change summary (both passes' results side by side).
    total += 1
    global OUT
    tmp = pathlib.Path(tempfile.mkdtemp())
    files = [str(one_pass(tmp / "pass-1", both_ok)), str(one_pass(tmp / "pass-2", {"t": "ok", "u": "FAILED"}))]
    real_out, real_argv = OUT, sys.argv
    OUT, sys.argv = tmp / "results.json", ["flaky-check.py", "--compare", *files]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            main()
        got = 0
    except SystemExit as e:
        got = e.code
    finally:
        out, (OUT, sys.argv) = OUT, (real_out, real_argv)
    written = json.loads(out.read_text()) if out.is_file() else {}
    if got != 1 or written.get("runs") != 2 or written.get("flaky") != ["a u"] or [
            t["results"] for t in written.get("tests", [])] != [["ok", "ok"], ["ok", "FAILED"]]:
        bad += 1
        print(f"WRONG --compare through main(): exit {got}, wrote {written}")
    # The whole script, with a crash in the run instead of cargo.
    total += 1
    real_run, real_out, real_argv = globals()["one_run"], OUT, sys.argv
    globals()["one_run"] = lambda extra: read_output(head + "test one ... ok\n", 0)
    OUT, sys.argv = pathlib.Path(tempfile.mkdtemp()) / "results.json", ["flaky-check.py", "--runs", "1"]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            main()
        got = 0
    except SystemExit as e:
        got = e.code
    finally:
        globals()["one_run"], OUT, sys.argv = real_run, real_out, real_argv
    if got != 1:
        bad += 1
        print(f"WRONG the script's own exit status: {got} after a crash")
    print(f"{total - bad} of {total} cases right")
    sys.exit(1 if bad else 0)


def finish(all_runs, problems):
    """Judges the runs, writes OUT, prints the verdict and exits with it."""
    runs = len(all_runs)
    keys, flaky, failed, status = judge(all_runs, problems)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({
        "runs": runs,
        "tests": [{"binary": b, "test": t.rsplit("::", 1)[-1], "path": t, "results": [r.get((b, t), "missing") for r in all_runs]} for b, t in keys],
        "flaky": [f"{b} {t}" for b, t in flaky],
        "failed": [f"{b} {t}" for b, t in failed],
        "problems": problems,
    }, indent=1))
    print(f"\n{len(keys)} tests, {runs} runs: {len(failed)} failed every time, {len(flaky)} flaky")
    for b, t in flaky:
        print(f"  FLAKY  {b} {t}: " + ", ".join(r.get((b, t), "missing") for r in all_runs))
    for b, t in failed:
        print(f"  FAILED {b} {t}")
    for p in problems:
        print(f"  BROKEN {p}")
    if not keys:
        print("no test results were found in the output")
    sys.exit(status)


def main():
    args = sys.argv[1:]
    if args[:1] == ["--self-test"]:
        self_test()
    if args[:1] == ["--compare"]:
        if len(args) != 3:
            sys.exit("usage: flaky-check.py --compare FILE FILE")
        finish(*read_passes(args[1:]))
    extra = args[args.index("--") + 1:] if "--" in args else []
    runs = int(args[args.index("--runs") + 1]) if "--runs" in args else 2
    all_runs, problems = [], []
    for i in range(runs):
        print(f"\n===== test run {i + 1} of {runs} =====\n", flush=True)
        results, trouble = one_run(extra)
        all_runs.append(results)
        problems += [f"run {i + 1}: {p}" for p in trouble]
    finish(all_runs, problems)

if __name__ == "__main__":
    main()
