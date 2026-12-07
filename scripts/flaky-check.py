#!/usr/bin/env python3
"""Runs SAM's test suite several times and compares each test's results.

    scripts/flaky-check.py [--runs N] [--part 1|2] [-- extra cargo test arguments]

A test that passes in one run and fails in another is *flaky*: its result
depends on timing or on other tests, not only on the code, so it gives no
reliable answer. Both flaky and failing tests make this script fail. So
does a test program that stops before its "test result" line (a crash, an
abort, a kill) and a cargo run that ends in an error without any failed
test (a build error, a crash after the last test): the per-test lines alone
would look green. The results are written to target/test-results.json
(scripts/push-summary.py reads them).

With --part, one of the suite's two parts runs instead of the whole suite
(CI runs the parts on two machines at the same time; PARTS below): part 1
is every crate but sam-runner, with all their tests and doc tests, and
sam-runner's library, programs and doc tests; part 2 is sam-runner's
integration tests (crates/sam-runner/tests/), the slower half. Its results
file also names the test programs the part was given and every test program
of the workspace, both read from Cargo's metadata (which needs no build),
and the programs that printed their "test result" line. A program the part
was given that printed no such line, one that ran without being given to
it, and a program line that names no single test program of the workspace
are problems of the run.

    scripts/flaky-check.py --merge [--status-only] --passes LIST --parts 2 --attempt N --runner NAME FOLDER

CI's job `test` downloads every part of every pass of one runner into
FOLDER, each into a folder of its own, part-PASS-PART-NAME, and judges them
here with the same judge() as runs on one machine. LIST is the passes of
the run, `[1]` for a change and `[1, 2]` at night or when started by hand:
the expected folders come from it, never from what was downloaded. The
parts of each pass are merged into one run of the suite; with two passes a
test that differs between them is flaky, and one missing from a pass counts
as a difference. It fails closed. Each of these fails the merge: an
expected folder that is missing or cannot be read; a folder or file that
is not expected; a part whose job did not end in success (the file
`job-status`, written by the part's last step); a part from another attempt
of the run than N (`run-attempt`); a folder whose `part-id` names another
pass, part or runner; a results file of another part; a test found in two
parts. So does a split that loses tests: in each pass, every test program
of the workspace must be on exactly one part's list, and every listed
program must have printed its result line. A nightly run that lost its
second pass fails; it never becomes a verdict of one pass. Another attempt
catches "Re-run failed jobs": it would merge a new part with old ones, and
at night it would check a flaky test once instead of twice; re-running all
jobs runs every part again. The merged result is written to
target/test-results.json.

With --status-only (a change to documents alone, where the parts ran only
the file checks and no tests), only each part's job status, attempt and
name are read; there are no results to merge.

    scripts/flaky-check.py --self-test   checks the reading, the parts and the merge
"""
import collections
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

# The two parts of the suite (--part): the arguments of each of the part's
# runs of Cargo, and which test programs of the workspace the part runs, by
# package and kind. Cargo cannot leave out single test targets, so part 1
# runs sam-runner's library and programs on their own, and its doc tests
# alone again: Cargo refuses --doc beside any other target option. "*"
# reaches Cargo as it is (no shell), which selects every integration test.
SPLIT = "sam-runner"
PARTS = {
    1: [["--workspace", "--exclude", SPLIT], ["-p", SPLIT, "--lib", "--bins"], ["-p", SPLIT, "--doc"]],
    2: [["-p", SPLIT, "--test", "*"]],
}


def in_part(part, package, kind):
    """Whether part `part` runs the test program of this package and kind."""
    if part == 1:
        return package != SPLIT or kind in ("lib", "bin", "doc")
    return part == 2 and package == SPLIT and kind == "test"


# Kinds of Cargo targets: every kind of library counts as "lib"; Cargo writes
# "Running unittests" for a library's, a program's and an example's tests.
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}
UNIT_KINDS = {"lib", "bin", "example"}
PROGRAM = re.compile(r"^\s*Running (unittests )?(\S+) \(([^)]*/)?([A-Za-z0-9_]+?)-[0-9a-f]{16}\)")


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


def cargo_test(args):
    """(output, exit status) of one run of Cargo's test command. A sandbox
    test that cannot build its sandbox fails instead of passing
    (SAM_REQUIRE_SANDBOX)."""
    p = subprocess.run(
        ["cargo", "test", "--locked", "--no-fail-fast", *args],
        cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        env={**os.environ, "SAM_REQUIRE_SANDBOX": "1"},
    )
    sys.stdout.write(p.stdout)
    return p.stdout, p.returncode


def cargo_metadata():
    """Cargo's description of the workspace's packages and their targets. It
    reads the manifests only and builds nothing; when it fails, the run
    stops here (no results file: the merge fails on it)."""
    p = subprocess.run(["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
                       cwd=ROOT, text=True, capture_output=True, check=False)
    if p.returncode != 0:
        sys.exit(f"cargo metadata ended with status {p.returncode}: {p.stderr.strip()}")
    return json.loads(p.stdout)


def workspace_programs(meta):
    """{program: (package, kind, name, source)} for every test program that
    Cargo's test command runs in the workspace `meta` describes: each
    target with tests switched on (a library's, a program's, an integration
    test's, an example's or a benchmark's whose manifest asks for it) and
    each library's doc tests. A program is named "PACKAGE KIND NAME", kind
    "doc" for doc tests; its source is the target's file as Cargo prints it,
    relative to its package."""
    out, members = {}, set(meta["workspace_members"])
    for pkg in meta["packages"]:
        if pkg["id"] not in members:
            continue
        root = pathlib.PurePath(pkg["manifest_path"]).parent
        for t in pkg["targets"]:
            kind = "lib" if set(t["kind"]) & LIB_KINDS else t["kind"][0]
            src = pathlib.PurePath(t["src_path"])
            src = (src.relative_to(root) if src.is_relative_to(root) else src).as_posix()
            if t.get("test") is True:
                out[f"{pkg['name']} {kind} {t['name']}"] = (pkg["name"], kind, t["name"], src)
            if kind == "lib" and t.get("doctest") is True:
                out[f"{pkg['name']} doc {t['name']}"] = (pkg["name"], "doc", t["name"], src)
    return out


def finished_programs(out, programs):
    """(the programs of `programs` that printed their "test result" line in
    one run's output, problems). Cargo names a test program by its source
    file and its binary's name ("Running tests/x.rs (.../x-HASH)"), doc
    tests by the library's name ("Doc-tests NAME"). Where two packages
    have a program of the same source and name, the package's folder in the
    binary's path (target/debug/build/PACKAGE/...) tells them apart; a line
    that still names no single program of the workspace is a problem, and
    the program it started is counted for none."""
    done, problems, current = [], [], None
    for line in out.splitlines():
        m, d = PROGRAM.match(line), DOCTESTS.match(line)
        if m or d:
            if m:
                unit, src, path, binary = bool(m.group(1)), m.group(2), m.group(3) or "", m.group(4)
                found = [k for k, (_, kind, name, s) in programs.items() if kind != "doc" and s == src
                         and name.replace("-", "_") == binary and (kind in UNIT_KINDS) == unit]
                if len(found) > 1:
                    found = [k for k in found if f"/build/{programs[k][0]}/" in "/" + path]
            else:
                found = [k for k, (_, kind, name, _) in programs.items()
                         if kind == "doc" and name.replace("-", "_") == d.group(1)]
            current = found[0] if len(found) == 1 else None
            if len(found) != 1:
                problems.append(f"{line.strip()}: {'more than one' if found else 'no'} test program of the "
                                "workspace has this name")
            continue
        if SUMMARY.match(line) and current:
            done.append(current)
            current = None
    return done, problems


def program_problems(given, finished):
    """What is wrong with a part's programs: one it was given that printed
    no result line, one that printed it without being given, one that ran
    twice."""
    twice = collections.Counter(finished)
    return ([f"{x}: given to this part, but it printed no test result line" for x in sorted(set(given) - set(finished))]
            + [f"{x}: ran, but is not one of this part's programs" for x in sorted(set(finished) - set(given))]
            + [f"{x}: ran {n} times" for x, n in sorted(twice.items()) if n > 1])


def one_run(extra, part=None, programs=None):
    """(results, problems, finished) for one run of the whole suite, or of
    one part of it: read_output() of each of the part's runs of Cargo
    together, and the programs of `programs` that printed their result line
    (None for the whole suite)."""
    if part is None:
        return (*read_output(*cargo_test(["--workspace", *extra])), None)
    results, problems, finished = {}, [], []
    for args in PARTS[part]:
        out, status = cargo_test([*args, *extra])
        found, trouble = read_output(out, status)
        problems += [f"{b} {t}: also in another of this part's runs of Cargo" for b, t in sorted(found.keys() & results.keys())]
        results.update(found)
        done, unknown = finished_programs(out, programs)
        finished += done
        problems += [f"cargo test {' '.join(args)}: {p}" for p in trouble + unknown]
    return results, problems, finished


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
# The passes --merge accepts, exactly as CI's expression writes them.
PASS_LISTS = {"[1]": [1], "[1, 2]": [1, 2]}
RUNNER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def number(data, key):
    """data[key] when it is a whole number (not true or false), else None."""
    value = data.get(key)
    return value if type(value) is int else None


def read_part(path, part):
    """(results, problems, lists) of one part's results file, written by
    --runs 1 --part PART; lists holds its "programs", "finished" and
    "workspace". Raises OSError or ValueError when it cannot be read."""
    data = json.loads(pathlib.Path(path).read_text())
    if not isinstance(data, dict) or number(data, "runs") != 1:
        raise ValueError("not the results of a single run")
    if number(data, "part") != part:
        raise ValueError(f"the results of part {data.get('part')!r}, not of part {part}")
    results = {}
    for t in data["tests"]:
        r = t["results"]
        if not isinstance(r, list) or len(r) != 1 or r[0] not in RESULTS:
            raise ValueError(f"an unreadable result for {t.get('path')!r}")
        key = (str(t["binary"]), str(t["path"]))
        if key in results:
            raise ValueError(f"the test {key[0]} {key[1]} twice")
        results[key] = r[0]
    problems = data["problems"]
    if not isinstance(problems, list):
        raise ValueError("an unreadable list of problems")
    lists = {}
    for k in ("programs", "finished", "workspace"):
        v = data[k]
        if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
            raise ValueError(f"an unreadable list of {k}")
        lists[k] = v
    return results, [str(p) for p in problems], lists


def part_status_problems(folder, attempt, name):
    """What is wrong with a part's job status, attempt and name, written
    beside its results file by the part's last step."""
    try:
        job = (folder / "job-status").read_text().strip()
        got = (folder / "run-attempt").read_text().strip()
        ident = (folder / "part-id").read_text().strip()
    except OSError as e:
        return [f"its job status cannot be read ({type(e).__name__}: {e})"]
    out = []
    if job != "success":
        out.append(f"its job ended in {job!r}, not success")
    if got != str(attempt):
        out.append(f"it comes from attempt {got!r} of this run, the merge from attempt {attempt!r}; a part that "
                   "was not run again would count once: re-run all jobs")
    if ident != name:
        out.append(f"it says it is {ident!r}: the artifact of another pass, part or runner")
    return out


def split_problems(parts, workspace):
    """What is wrong with how the parts of one pass, {part: lists}, divide
    the workspace's test programs: each must be on exactly one part's list,
    and each part's programs must be the ones that printed a result line."""
    errs = [] if workspace else ["the parts name no test program of the workspace"]
    count = collections.Counter(x for lists in parts.values() for x in lists["programs"])
    errs += [f"{x}: a test program of the workspace in no part" for x in sorted(set(workspace) - set(count))]
    errs += [f"{x}: listed {n} times in the parts" for x, n in sorted(count.items()) if n > 1]
    errs += [f"{x}: listed in a part, but no test program of the workspace" for x in sorted(set(count) - set(workspace))]
    for q, lists in sorted(parts.items()):
        errs += [f"part {q}: {p}" for p in program_problems(lists["programs"], lists["finished"])]
    return errs


def merge(folder, passes, parts, attempt, runner, status_only=False):
    """(all_runs, problems) for judge() from the parts in `folder`: one run
    per pass, its parts merged. A part that cannot be read adds no results
    and a problem, so the merge fails (fail closed). With status_only, only
    each part's job status, attempt and name are read."""
    folder = pathlib.Path(folder)
    expected = [f"part-{p}-{q}-{runner}" for p in passes for q in range(1, parts + 1)]
    problems = []
    try:
        found = sorted(e.name for e in folder.iterdir())
    except OSError as e:
        found = []
        problems.append(f"the folder of the parts cannot be read ({type(e).__name__}: {e})")
    problems += [f"{x}: not one of this run's parts ({', '.join(expected)})" for x in found if x not in expected]
    all_runs, read = [], {}
    for p in passes:
        merged, origin = {}, {}
        for q in range(1, parts + 1):
            name = f"part-{p}-{q}-{runner}"
            where = f"pass {p}, part {q}"
            d = folder / name
            if not d.is_dir():
                problems.append(f"{where}: {name} is missing")
                continue
            problems += [f"{where}: {x}" for x in part_status_problems(d, attempt, name)]
            if status_only:
                continue
            try:
                results, trouble, lists = read_part(d / "test-results.json", q)
            except (OSError, ValueError, KeyError, TypeError) as e:
                problems.append(f"{where}: its results cannot be read ({type(e).__name__}: {e})")
                continue
            problems += [f"{where}: {x}" for x in trouble]
            for k in sorted(results.keys() & merged.keys()):
                problems.append(f"{where}: the test {k[0]} {k[1]} is in part {origin[k]} too")
            for k, r in results.items():
                if k not in merged:
                    merged[k], origin[k] = r, q
            read[(p, q)] = lists
        if not status_only:
            all_runs.append(merged)
    spaces = {tuple(sorted(lists["workspace"])) for lists in read.values()}
    if len(spaces) > 1:
        problems.append("the parts name different test programs for the workspace (from different commits?)")
    elif spaces:
        workspace = next(iter(spaces))
        for p in passes:
            if all((p, q) in read for q in range(1, parts + 1)):
                problems += [f"pass {p}: {x}" for x in split_problems(
                    {q: read[(p, q)] for q in range(1, parts + 1)}, workspace)]
    return all_runs, problems


def self_test():
    """Feeds made-up cargo output, metadata and parts through the script."""
    global OUT
    head ="     Running tests/a.rs (target/debug/build/sam-core/0123456789abcdef/out/a-0123456789abcdef)\nrunning 2 tests\n"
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

    # The test programs of a workspace, from made-up metadata: every target
    # with tests switched on and every library's doc tests, nothing else.
    def target(kind, name, src, test=True, doctest=False):
        return {"kind": [kind], "name": name, "src_path": src, "test": test, "doctest": doctest}

    def package(name, *targets, member=True):
        return name, member, {"id": f"{name} 0.1.0", "name": name, "manifest_path": f"/w/crates/{name}/Cargo.toml",
                              "targets": [{**t, "src_path": f"/w/crates/{name}/{t['src_path']}"} for t in targets]}

    def metadata(*packages):
        return {"workspace_members": [p["id"] for _, member, p in packages if member],
                "packages": [p for _, _, p in packages]}
    meta = metadata(
        package("sam-core", target("lib", "sam_core", "src/lib.rs", doctest=True), target("test", "a", "tests/a.rs"),
                target("custom-build", "build-script-build", "build.rs", test=False),
                target("example", "show", "examples/show.rs", test=False),
                target("bench", "speed", "benches/speed.rs")),
        package("sam-jail-cli", target("bin", "sam-jail-run", "src/bin/sam-jail-run.rs"), target("test", "b", "tests/b.rs")),
        package("sam-runner", target("lib", "sam_runner", "src/lib.rs", doctest=True), target("test", "b", "tests/b.rs"),
                target("test", "c", "tests/c.rs")),
        package("outside", target("lib", "outside", "src/lib.rs", doctest=True), member=False),
    )
    programs = workspace_programs(meta)
    want_programs = {"sam-core lib sam_core", "sam-core doc sam_core", "sam-core test a", "sam-core bench speed",
                     "sam-jail-cli bin sam-jail-run", "sam-jail-cli test b", "sam-runner lib sam_runner",
                     "sam-runner doc sam_runner", "sam-runner test b", "sam-runner test c"}
    total += 1
    if set(programs) != want_programs or programs["sam-runner test c"] != ("sam-runner", "test", "c", "tests/c.rs"):
        bad += 1
        print(f"WRONG the test programs of the workspace: {sorted(programs)}")
    # The two parts hold every program exactly once; a kind of program that
    # sam-runner does not have yet (here a benchmark) lands in no part,
    # which the merge's split check then finds.
    total += 2
    by_part = {q: {k for k, (pkg, kind, _, _) in programs.items() if in_part(q, pkg, kind)} for q in PARTS}
    if by_part[1] & by_part[2] or by_part[1] | by_part[2] != want_programs or by_part[2] != {
            "sam-runner test b", "sam-runner test c"}:
        bad += 1
        print(f"WRONG the parts: {by_part}")
    with_bench = workspace_programs(metadata(package("sam-runner", target("bench", "speed", "benches/speed.rs"))))
    if any(in_part(q, "sam-runner", kind) for q in PARTS for (_, kind, _, _) in with_bench.values()):
        bad += 1
        print("WRONG a benchmark of sam-runner is in a part, though neither part's runs of Cargo run it")

    # Which programs printed their result line, from Cargo's own lines.
    def running(src, name, pkg="sam-runner", unit=False, layout="build"):
        where = f"target/debug/build/{pkg}/0123456789abcdef/out" if layout == "build" else "target/debug/deps"
        return f"     Running {'unittests ' if unit else ''}{src} ({where}/{name}-0123456789abcdef)\nrunning 1 test\n"
    summary = "test x ... ok\n\ntest result: ok. 1 passed\n"
    # (name, output, programs that printed their line, number of problems)
    program_cases = [
        ("a library, an integration test and doc tests",
         running("src/lib.rs", "sam_runner", unit=True) + summary + running("tests/c.rs", "c") + summary
         + "   Doc-tests sam_runner\n" + summary, ["sam-runner lib sam_runner", "sam-runner test c",
                                                    "sam-runner doc sam_runner"], 0),
        ("a program's tests (its name with dashes)", running("src/bin/sam-jail-run.rs", "sam_jail_run", "sam-jail-cli",
                                                             unit=True) + summary, ["sam-jail-cli bin sam-jail-run"], 0),
        ("a program without its result line", running("tests/c.rs", "c") + "test x ... ok\n", [], 0),
        ("a program the workspace does not have", running("tests/d.rs", "d") + summary, [], 1),
        ("doc tests of a library the workspace does not have", "   Doc-tests sam_other\n" + summary, [], 1),
        ("the same file and name in two packages, told apart by the build folder",
         running("tests/b.rs", "b", "sam-jail-cli") + summary + running("tests/b.rs", "b") + summary,
         ["sam-jail-cli test b", "sam-runner test b"], 0),
        ("the same file and name in two packages, in the older layout",
         running("tests/b.rs", "b", layout="deps") + summary, [], 1),
        ("a library's file in an integration test's line", running("src/lib.rs", "sam_runner") + summary, [], 1),
    ]
    for name, out, want_done, n_problems in program_cases:
        total += 1
        done, problems = finished_programs(out, programs)
        if done != want_done or len(problems) != n_problems:
            bad += 1
            print(f"WRONG which programs printed their result line, {name}: {done}, problems {problems}")
    # program_problems: given, finished, the number of problems.
    for name, given, done, n_problems in [
        ("all given ran", ["p", "q"], ["q", "p"], 0),
        ("one given did not print its line", ["p", "q"], ["p"], 1),
        ("one ran without being given", ["p"], ["p", "q"], 1),
        ("one ran twice", ["p"], ["p", "p"], 1),
    ]:
        total += 1
        if len(program_problems(given, done)) != n_problems:
            bad += 1
            print(f"WRONG a part's programs, {name}: {program_problems(given, done)}")

    # A whole part through main(), with made-up metadata and Cargo output:
    # its results file names its part, its programs, the workspace's, and
    # the ones that printed their result line.
    lines = {
        ("--workspace", "--exclude", SPLIT): running("src/lib.rs", "sam_core", "sam-core", unit=True) + summary
        + running("tests/a.rs", "a", "sam-core") + summary + running("benches/speed.rs", "speed", "sam-core") + summary
        + running("src/bin/sam-jail-run.rs", "sam_jail_run", "sam-jail-cli", unit=True) + summary
        + running("tests/b.rs", "b", "sam-jail-cli") + summary + "   Doc-tests sam_core\n" + summary,
        ("-p", SPLIT, "--lib", "--bins"): running("src/lib.rs", "sam_runner", unit=True) + summary,
        ("-p", SPLIT, "--doc"): "   Doc-tests sam_runner\n" + summary,
        ("-p", SPLIT, "--test", "*"): running("tests/b.rs", "b") + summary + running("tests/c.rs", "c") + summary,
    }

    def through_main(argv, outputs, workspace=None):
        """(exit status, the results file written) of main() with argv; an
        output is Cargo's text, or (text, Cargo's exit status); the
        workspace is `meta` unless given."""
        global OUT
        real = globals()["cargo_test"], globals()["cargo_metadata"], OUT, sys.argv
        globals()["cargo_test"] = lambda args: (o if isinstance(o := outputs[tuple(args)], tuple) else (o, 0))
        globals()["cargo_metadata"] = lambda: meta if workspace is None else workspace
        OUT, sys.argv = pathlib.Path(tempfile.mkdtemp()) / "results.json", ["flaky-check.py", *argv]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
            got = 0
        except SystemExit as e:
            got = e.code
        finally:
            out = OUT
            globals()["cargo_test"], globals()["cargo_metadata"], OUT, sys.argv = real
        return got, json.loads(out.read_text()) if out.is_file() else {}
    total += 1
    got, written = through_main(["--runs", "1", "--part", "2"], lines)
    if got != 0 or written.get("part") != 2 or written.get("programs") != ["sam-runner test b", "sam-runner test c"] \
            or written.get("finished") != written.get("programs") or written.get("workspace") != sorted(want_programs) \
            or len(written.get("tests", [])) != 2:
        bad += 1
        print(f"WRONG part 2 through main(): exit {got}, wrote {written}")
    total += 1
    got, written = through_main(["--runs", "1", "--part", "1"], lines)
    if got != 0 or written.get("part") != 1 or len(written.get("programs", [])) != 8 \
            or written.get("finished") != written.get("programs"):
        bad += 1
        print(f"WRONG part 1 through main(): exit {got}, wrote {written}")
    # A part fails when a program it was given printed no result line (here
    # Cargo's selection missed it), when Cargo ran one it was not given, and
    # when it is called with a part that does not exist.
    for name, argv, outputs in [
        ("a given program that did not run", ["--runs", "1", "--part", "2"],
         {**lines, ("-p", SPLIT, "--test", "*"): running("tests/b.rs", "b") + summary}),
        ("a program run that the part was not given", ["--runs", "1", "--part", "1"],
         {**lines, ("-p", SPLIT, "--lib", "--bins"): lines[("-p", SPLIT, "--lib", "--bins")]
          + running("tests/c.rs", "c") + summary}),
        ("a part that does not exist", ["--runs", "1", "--part", "3"], lines),
    ]:
        total += 1
        got, _ = through_main(argv, outputs)
        if got in (0, None):
            bad += 1
            print(f"WRONG {name}: exit {got}")
    # Two more ways a part fails, each caught by its own check alone. Part
    # 1's runs of Cargo are read into one set of results: a crate's
    # integration test named like sam-runner's library (sam_runner) prints
    # the same program and test name in another run, and its FAILED must
    # not be overwritten by the other run's ok (its run's status is
    # explained by the FAILED line, so it adds no problem). And a part whose
    # selection holds no test program of the workspace fails, even when the
    # output holds a test result that belongs to no program.
    twin = json.loads(json.dumps(meta))
    next(p for p in twin["packages"] if p["name"] == "sam-core")["targets"].append(
        {**target("test", "sam_runner", "tests/sam_runner.rs"), "src_path": "/w/crates/sam-core/tests/sam_runner.rs"})
    whole = ("--workspace", "--exclude", SPLIT)
    bare = metadata(package("sam-core", target("lib", "sam_core", "src/lib.rs")),
                    package("sam-runner", target("lib", "sam_runner", "src/lib.rs")))
    for name, argv, outputs, workspace in [
        ("a FAILED in one of part 1's runs of Cargo, an ok of the same program and test name in another",
         ["--runs", "1", "--part", "1"],
         {**lines, whole: (lines[whole] + running("tests/sam_runner.rs", "sam_runner", "sam-core")
                           + "test x ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed\n", 101)}, twin),
        ("a part given no test program", ["--runs", "1", "--part", "2"], {("-p", SPLIT, "--test", "*"): summary}, bare),
    ]:
        total += 1
        got, _ = through_main(argv, outputs, workspace)
        if got in (0, None):
            bad += 1
            print(f"WRONG {name}: exit {got}")

    # --merge: CI's parts of one runner, each written into its own folder by
    # --runs 1 --part with the job's status beside it. Every way a part can
    # be missing, unreadable, failed, from elsewhere, or a split that lost
    # a test fails the merge.
    def write_part(base, name, tests=None, problems=(), job="success", attempt="1", runs=1, part=None, ident=None,
                   programs=None, finished=None, workspace=None, edit=None, raw=None):
        """One part's folder as the part's last step and --part write it;
        None leaves a file out."""
        folder = base / name
        folder.mkdir()
        q = int(name.split("-")[2])
        programs = [f"p{q}"] if programs is None else programs
        if raw is not None:
            (folder / "test-results.json").write_text(raw)
        elif tests is not None:
            data = {"runs": runs, "problems": list(problems), "part": q if part is None else part,
                    "tests": [{"binary": "a", "test": t, "path": t, "results": [r]} for t, r in tests.items()],
                    "programs": programs, "finished": programs if finished is None else finished,
                    "workspace": programs if workspace is None else workspace}
            if edit:
                edit(data)
            (folder / "test-results.json").write_text(json.dumps(data))
        for file, value in (("job-status", job), ("run-attempt", attempt), ("part-id", name if ident is None else ident)):
            if value is not None:
                (folder / file).write_text(value + "\n")

    both_ok = {"t": "ok", "u": "ok"}
    one, two = "part-1-1-r", "part-2-1-r"

    def unread(change):
        """A results file that is good but for `change`."""
        return {"tests": both_ok, "edit": change}
    # (name, passes, number of parts, {folder: write_part's arguments},
    # (flaky, failed, problems), exit). Runner r, attempt 1. First the
    # passes of one part each, then the two parts CI runs.
    merges = [
        ("both passes pass", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": both_ok}}, (0, 0, 0), 0),
        ("one test flaky between the passes", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": {"t": "ok", "u": "FAILED"}}},
         (1, 0, 0), 1),
        ("one test failed in both passes", [1, 2], 1, {one: {"tests": {"t": "FAILED", "u": "ok"}},
                                                     two: {"tests": {"t": "FAILED", "u": "ok"}}}, (0, 1, 0), 1),
        ("ignored in one pass", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": {"t": "ok", "u": "ignored"}}}, (0, 0, 0), 0),
        ("a test missing in one pass", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": {"t": "ok"}}}, (1, 0, 0), 1),
        ("a pass stopped early", [1, 2], 1, {one: {"tests": both_ok, "problems": ["run 1: tests/a.rs stopped before "
                                                                                "its test result line"]},
                                           two: {"tests": both_ok}}, (0, 0, 1), 1),
        ("a part whose job failed", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": both_ok, "job": "failure"}}, (0, 0, 1), 1),
        ("a part whose job was cancelled", [1, 2], 1, {one: {"tests": both_ok, "job": "cancelled"}, two: {"tests": both_ok}},
         (0, 0, 1), 1),
        ("a part without its job status", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": both_ok, "job": None}},
         (0, 0, 1), 1),
        ("a part without its attempt", [1, 2], 1, {one: {"tests": both_ok}, two: {"tests": both_ok, "attempt": None}},
         (0, 0, 1), 1),
        ("a part from an earlier attempt (re-run failed jobs)", [1, 2], 1,
         {one: {"tests": both_ok}, two: {"tests": both_ok, "attempt": "2"}}, (0, 0, 1), 1),
        ("both passes from another attempt", [1, 2], 1, {one: {"tests": both_ok, "attempt": "2"},
                                                       two: {"tests": both_ok, "attempt": "2"}}, (0, 0, 2), 1),
        ("a result list of two words", [1, 2], 1,
         {one: unread(lambda d: d["tests"][0].update(results=["ok", "ok"])), two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("problems that are not a list", [1, 2], 1, {one: unread(lambda d: d.update(problems={})), two: {"tests": both_ok}},
         (2, 0, 1), 1),
        ("a file that is a list", [1, 2], 1, {one: {"raw": "[" + json.dumps({"runs": 1}) + "]"}, two: {"tests": both_ok}},
         (2, 0, 1), 1),
        ("a missing pass", [1, 2], 1, {two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("an unreadable results file", [1, 2], 1, {one: {"raw": "{not json"}, two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("a results file of two runs", [1, 2], 1, {one: {"tests": both_ok, "runs": 2}, two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("a result word that is not one", [1, 2], 1, {one: {"tests": {"t": "ok", "u": "passed"}}, two: {"tests": both_ok}},
         (2, 0, 1), 1),
        ("both passes missing", [1, 2], 1, {}, (0, 0, 2), 1),
        ("a results file missing beside a good status", [1, 2], 1, {one: {}, two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("runs written as true", [1, 2], 1, {one: unread(lambda d: d.update(runs=True)), two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("a test written twice in a part", [1, 2], 1,
         {one: unread(lambda d: d["tests"].append(d["tests"][0])), two: {"tests": both_ok}}, (2, 0, 1), 1),
        ("a list of programs that is not one", [1, 2], 1,
         {one: unread(lambda d: d.update(finished="p1")), two: {"tests": both_ok}}, (2, 0, 1), 1),
    ]
    # The two parts, as CI runs them: t in part 1, u in part 2.
    p1 = {"tests": {"t": "ok"}, "workspace": ["p1", "p2"]}
    p2 = {"tests": {"u": "ok"}, "workspace": ["p1", "p2"]}
    pr = {"part-1-1-r": p1, "part-1-2-r": p2}
    night = {**pr, "part-2-1-r": p1, "part-2-2-r": p2}
    merges += [
        ("a change's single pass", [1], 2, pr, (0, 0, 0), 0),
        ("a change's single pass, a test failed", [1], 2, {**pr, "part-1-2-r": {**p2, "tests": {"u": "FAILED"}}}, (0, 1, 0), 1),
        ("a part missing", [1], 2, {"part-1-1-r": p1}, (0, 0, 1), 1),
        ("an unexpected folder (another runner's part)", [1], 2, {**pr, "part-1-1-r-arm": p1}, (0, 0, 1), 1),
        ("a part from another attempt", [1], 2, {**pr, "part-1-2-r": {**p2, "attempt": "2"}}, (0, 0, 1), 1),
        ("a part that says it is another runner's", [1], 2, {**pr, "part-1-1-r": {**p1, "ident": "part-1-1-r-arm"}},
         (0, 0, 1), 1),
        ("a part that says it is another pass's", [1], 2, {**pr, "part-1-2-r": {**p2, "ident": "part-2-2-r"}}, (0, 0, 1), 1),
        ("the results file of the other part", [1], 2, {**pr, "part-1-2-r": {**p2, "part": 1}}, (0, 0, 1), 1),
        ("a test in both parts", [1], 2, {**pr, "part-1-2-r": {**p2, "tests": {"t": "ok", "u": "ok"}}}, (0, 0, 1), 1),
        ("a test program in no part", [1], 2, {**pr, "part-1-2-r": {**p2, "programs": []}}, (0, 0, 1), 1),
        ("a test program in both parts", [1], 2, {**pr, "part-1-2-r": {**p2, "programs": ["p1", "p2"]}}, (0, 0, 1), 1),
        ("a listed program that printed no result line", [1], 2, {**pr, "part-1-2-r": {**p2, "finished": []}},
         (0, 0, 1), 1),
        ("a program that ran without being listed", [1], 2, {**pr, "part-1-1-r": {**p1, "finished": ["p1", "p2"]}},
         (0, 0, 1), 1),
        ("a program that is not the workspace's", [1], 2, {**pr, "part-1-2-r": {**p2, "programs": ["p2", "p3"],
                                                                                 "finished": ["p2", "p3"]}}, (0, 0, 1), 1),
        ("parts that name different workspaces", [1], 2, {**pr, "part-1-2-r": {**p2, "workspace": ["p1", "p2", "p3"]}},
         (0, 0, 1), 1),
        ("parts that name no program at all", [1], 2, {"part-1-1-r": {**p1, "programs": [], "workspace": []},
                                                      "part-1-2-r": {**p2, "programs": [], "workspace": []}}, (0, 0, 1), 1),
        # Lists that agree with each other but hold what --part never
        # writes: only the check of each entry fails them.
        ("program names that are not text", [1], 2, {"part-1-1-r": {**p1, "programs": [1], "workspace": [1, 2]},
                                                    "part-1-2-r": {**p2, "programs": [2], "workspace": [1, 2]}},
         (0, 0, 2), 1),
        ("an empty program name", [1], 2, {"part-1-1-r": {**p1, "programs": ["p1", ""], "workspace": ["p1", "p2", ""]},
                                          "part-1-2-r": {**p2, "workspace": ["p1", "p2", ""]}}, (0, 0, 2), 1),
        ("a nightly run, both passes good", [1, 2], 2, night, (0, 0, 0), 0),
        ("a nightly run, a test flaky between the passes after merging", [1, 2], 2,
         {**night, "part-2-2-r": {**p2, "tests": {"u": "FAILED"}}}, (1, 0, 0), 1),
        ("a nightly run with only pass 1", [1, 2], 2, pr, (2, 0, 2), 1),
        ("a nightly run that lost a part of pass 2", [1, 2], 2, {**pr, "part-2-1-r": p1}, (1, 0, 1), 1),
        ("a file in the place of a part's folder", [1], 2, {**pr, "part-1-1-r": "file"}, (0, 0, 1), 1),
        ("no folder of the parts at all", [1], 2, None, (0, 0, 3), 1),
    ]

    def lay_out(folders):
        """A folder of downloads holding `folders` (None: no folder at all)."""
        base = pathlib.Path(tempfile.mkdtemp()) / "parts"
        if folders is None:
            return base
        base.mkdir()
        for name, spec in folders.items():
            if spec == "file":
                (base / name).write_text("x\n")
            else:
                write_part(base, name, **spec)
        return base
    for name, passes, parts, folders, (n_flaky, n_failed, n_problems), want in merges:
        total += 1
        try:
            all_runs, problems = merge(lay_out(folders), passes, parts, "1", "r")
            _, flaky, failed, got = judge(all_runs, problems)
            found = (len(flaky), len(failed), len(problems), got)
        except Exception as e:  # noqa: BLE001 - a crash is a wrong answer here
            found, problems = f"a crash: {type(e).__name__}: {e}", []
        if found != (n_flaky, n_failed, n_problems, want):
            bad += 1
            print(f"WRONG --merge, {name}: (flaky, failed, problems, exit) {found}: {problems}")
    # Documents alone: no results files, only each part's status is read.
    # (name, folders, number of problems)
    status_parts = {"part-1-1-r": {}, "part-1-2-r": {}}
    status_only = [
        ("documents alone, both parts succeeded", status_parts, 0),
        ("documents alone, a file check failed", {**status_parts, "part-1-1-r": {"job": "failure"}}, 1),
        ("documents alone, a part without its status", {**status_parts, "part-1-2-r": {"job": None}}, 1),
        ("documents alone, a part from an earlier attempt", {**status_parts, "part-1-2-r": {"attempt": "2"}}, 1),
        ("documents alone, a part missing", {"part-1-1-r": {}}, 1),
        ("documents alone, an unexpected folder", {**status_parts, "part-1-1-r-arm": {}}, 1),
    ]
    for name, folders, n_problems in status_only:
        total += 1
        try:
            all_runs, problems = merge(lay_out(folders), [1], 2, "1", "r", status_only=True)
            found = (len(all_runs), len(problems))
        except Exception as e:  # noqa: BLE001 - a crash is a wrong answer here
            found, problems = f"a crash: {type(e).__name__}: {e}", []
        if found != (0, n_problems):
            bad += 1
            print(f"WRONG --merge --status-only, {name}: (runs read, problems) {found}: {problems}")

    # The whole --merge, through main(): its exit status and the file it
    # writes for the change summary (both passes' results side by side), and
    # the arguments it refuses.
    def through_merge(argv):
        """(exit status, the results file written) of main() with --merge and argv."""
        global OUT
        real_out, real_argv = OUT, sys.argv
        OUT, sys.argv = pathlib.Path(tempfile.mkdtemp()) / "results.json", ["flaky-check.py", "--merge", *argv]
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
            got = 0
        except SystemExit as e:
            got = e.code
        finally:
            out, (OUT, sys.argv) = OUT, (real_out, real_argv)
        return got, json.loads(out.read_text()) if out.is_file() else {}
    total += 1
    folder = str(lay_out({**night, "part-2-2-r": {**p2, "tests": {"u": "FAILED"}}}))
    got, written = through_merge(["--passes", "[1, 2]", "--parts", "2", "--attempt", "1", "--runner", "r", folder])
    if got != 1 or written.get("runs") != 2 or written.get("flaky") != ["a u"] or [
            t["results"] for t in written.get("tests", [])] != [["ok", "ok"], ["ok", "FAILED"]]:
        bad += 1
        print(f"WRONG --merge through main(): exit {got}, wrote {written}")
    good = str(lay_out(pr))
    # Pass 2's parts, good in themselves: only the refusal of the pass list
    # [2] stops a merge of them.
    good_2 = str(lay_out({"part-2-1-r": p1, "part-2-2-r": p2}))
    # want: the exit status, or "usage" for arguments refused before any
    # part is read (sys.exit with the usage line): a refusal the merge
    # would also have failed on must still come from the argument check.
    for name, argv, want in [
        ("a change's pass, good", ["--passes", "[1]", "--parts", "2", "--attempt", "1", "--runner", "r", good], 0),
        ("documents alone, both parts succeeded", ["--status-only", "--passes", "[1]", "--parts", "2", "--attempt", "1",
                                                   "--runner", "r", str(lay_out(status_parts))], 0),
        ("documents alone, a part failed", ["--status-only", "--passes", "[1]", "--parts", "2", "--attempt", "1",
                                            "--runner", "r", str(lay_out({**status_parts, "part-1-2-r": {"job": "failure"}}))], 1),
        ("a pass list CI does not write", ["--passes", "[2]", "--parts", "2", "--attempt", "1", "--runner", "r", good_2],
         "usage"),
        ("a pass list in another spelling", ["--passes", "[1.0]", "--parts", "2", "--attempt", "1", "--runner", "r", good],
         "usage"),
        ("another number of parts", ["--passes", "[1]", "--parts", "1", "--attempt", "1", "--runner", "r", good], "usage"),
        ("no runner", ["--passes", "[1]", "--parts", "2", "--attempt", "1", good], "usage"),
        ("a runner that is a path", ["--passes", "[1]", "--parts", "2", "--attempt", "1", "--runner", "../r", good],
         "usage"),
        ("a pass list given twice", ["--passes", "[1]", "--passes", "[1]", "--parts", "2", "--attempt", "1",
                                     "--runner", "r", good], "usage"),
        ("no folder", ["--passes", "[1]", "--parts", "2", "--attempt", "1", "--runner", "r"], "usage"),
    ]:
        total += 1
        got, _ = through_merge(argv)
        refused = isinstance(got, str) and got.startswith("usage:")
        if (not refused) if want == "usage" else got != want:
            bad += 1
            print(f"WRONG --merge through main(), {name}: exit {got!r}, expected {want!r}")
    # The whole script, with a crash in the run instead of cargo.
    total += 1
    real_run, real_out, real_argv = globals()["one_run"], OUT, sys.argv
    globals()["one_run"] = lambda extra, part=None, programs=None: (*read_output(head + "test one ... ok\n", 0), None)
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


def finish(all_runs, problems, more=None):
    """Judges the runs, writes OUT (with `more`, a part's lists, beside the
    results), prints the verdict and exits with it."""
    runs = len(all_runs)
    keys, flaky, failed, status = judge(all_runs, problems)
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({
        "runs": runs,
        "tests": [{"binary": b, "test": t.rsplit("::", 1)[-1], "path": t, "results": [r.get((b, t), "missing") for r in all_runs]} for b, t in keys],
        "flaky": [f"{b} {t}" for b, t in flaky],
        "failed": [f"{b} {t}" for b, t in failed],
        "problems": problems,
        **(more or {}),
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


def merge_main(args):
    """--merge [--status-only] --passes LIST --parts N --attempt N --runner NAME FOLDER; exits."""
    usage = ("usage: flaky-check.py --merge [--status-only] --passes '[1]'|'[1, 2]' --parts "
             f"{len(PARTS)} --attempt N --runner NAME FOLDER")
    status_only = "--status-only" in args
    args = [a for a in args if a != "--status-only"]
    opts, rest, i = {}, [], 0
    while i < len(args):
        if args[i] in ("--passes", "--parts", "--attempt", "--runner") and args[i] not in opts and i + 1 < len(args):
            opts[args[i]] = args[i + 1]
            i += 2
        else:
            rest.append(args[i])
            i += 1
    if (len(opts) != 4 or len(rest) != 1 or opts["--passes"] not in PASS_LISTS or opts["--parts"] != str(len(PARTS))
            or not RUNNER_NAME.fullmatch(opts["--runner"])):
        sys.exit(usage)
    passes = PASS_LISTS[opts["--passes"]]
    all_runs, problems = merge(rest[0], passes, len(PARTS), opts["--attempt"], opts["--runner"], status_only)
    if not status_only:
        finish(all_runs, problems)
    print(f"Documents alone: the job status of each part read ({len(passes)} passes of {len(PARTS)} parts), "
          "no tests to merge.")
    for p in problems:
        print(f"  BROKEN {p}")
    sys.exit(1 if problems else 0)


def main():
    args = sys.argv[1:]
    if args[:1] == ["--self-test"]:
        self_test()
    if args[:1] == ["--merge"]:
        merge_main(args[1:])
    extra = args[args.index("--") + 1:] if "--" in args else []
    own = args[:args.index("--")] if "--" in args else args
    runs = int(own[own.index("--runs") + 1]) if "--runs" in own else 2
    part = programs = given = finished = None
    if "--part" in own:
        value = own[own.index("--part") + 1:own.index("--part") + 2]
        if value not in (["1"], ["2"]):
            sys.exit("usage: flaky-check.py [--runs N] [--part 1|2] [-- extra cargo test arguments]")
        part = int(value[0])
        programs = workspace_programs(cargo_metadata())
        given = sorted(k for k, (package, kind, _, _) in programs.items() if in_part(part, package, kind))
    all_runs, problems = [], []
    for i in range(runs):
        print(f"\n===== test run {i + 1} of {runs} =====\n", flush=True)
        results, trouble, done = one_run(extra, part, programs)
        all_runs.append(results)
        problems += [f"run {i + 1}: {p}" for p in trouble]
        if part is not None:
            problems += [f"run {i + 1}: {p}" for p in program_problems(given, done)]
            finished = set(done) if finished is None else finished & set(done)
    more = None
    if part is not None:
        if not given:
            problems.append(f"part {part} was given no test program")
        print(f"\npart {part}: given {len(given)} of the workspace's {len(programs)} test programs; "
              f"{len(finished or ())} of them printed their result line in every run")
        more = {"part": part, "programs": given, "finished": sorted(finished or ()), "workspace": sorted(programs)}
    finish(all_runs, problems, more)


if __name__ == "__main__":
    main()
