#!/usr/bin/env python3
"""The summary of a change, for the CI run page: which of SAM's functions
the changed files touch, how their tests did, and for reviewers what the
change adds to or removes from the test library, the function map and the
contract map (which are not kept in the repository, so a pull request's
diff no longer shows them).

    scripts/push-summary.py BASE [HEAD]
    scripts/push-summary.py --self-test

BASE and HEAD are commits (HEAD defaults to the current one). The touched
functions come from docs/functions.toml (scripts/function-map.py), the
results from target/test-results.json (scripts/flaky-check.py). The tests,
functions and contracts of both commits are read with git, so the job
needs the history down to BASE. An empty BASE (a run without a commit to
compare with, such as a scheduled one) prints one line and succeeds. The
summary goes to $GITHUB_STEP_SUMMARY when set, otherwise to the terminal.
"""
import collections
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def tests_line(res):
    """The run page's line on the tests, from scripts/flaky-check.py's
    results file (`res`, its JSON; no runs when the file is missing). A
    change's tests run once, so no two runs were compared: the flaky count
    is named only for two runs or more. A run whose parts all went missing
    still leaves a results file, with a run and no tests."""
    runs, total, failed = res["runs"], len(res["tests"]), len(res["failed"])
    if runs == 0:
        return "Tests: no test results were found (target/test-results.json is missing)."
    if total == 0:
        return ("Tests: no test results arrived from this run's parts; the step \"Tests, the parts merged and the "
                "passes compared\" of this job names what went wrong.")
    if runs == 1:
        return (f"Tests: {total} ran once; {failed} failed. Whether a test is flaky (gives different results "
                "from run to run) is checked by the nightly run, which runs every test twice.")
    return f"Tests: {total} ran {runs} times; {failed} failed, {len(res['flaky'])} gave different results between runs (flaky)."


def read_results(path):
    """scripts/flaky-check.py's results file at `path`, or no runs and no
    tests when the file is missing."""
    return json.loads(path.read_text()) if path.exists() else {"tests": [], "flaky": [], "failed": [], "runs": 0}


spec = importlib.util.spec_from_file_location("function_map", ROOT / "scripts" / "function-map.py")
fmap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fmap)


NO_BASE = "No base commit: no summary of changes."
# Only what map_changes compares: tests by crate and name, functions and
# contracts by id and promise.
NOTHING_LISTED = ("No test added or removed, and no function or contract added, removed or given a new promise. "
                  "Nothing else is compared here: not a test's promise, nor a function's tests, code, checks, "
                  "gap or area, nor a contract's other fields.")


def git_bytes(root, *args):
    """git's answer as bytes, or None when git fails."""
    p = subprocess.run(["git", "-C", str(root), *args], check=False, capture_output=True)
    return p.stdout if p.returncode == 0 else None


def tests_at(root, commit):
    """The tests of a commit, as a count of (crate, name) -> promise list;
    None when git cannot read the commit."""
    parts = fmap.lib.PARTS
    listing = git_bytes(root, "ls-tree", "-r", "-z", "--name-only", commit, "--", *(f"crates/{p}" for p in parts))
    if listing is None:
        return None
    paths = [x.decode() for x in listing.split(b"\0") if x.endswith(b".rs")]
    if not paths:
        return {}
    # One git process for every file: `cat-file --batch` answers each
    # "<commit>:<path>" with a header line and the content.
    request = "".join(f"{commit}:{path}\n" for path in paths).encode()
    p = subprocess.run(["git", "-C", str(root), "cat-file", "--batch"], input=request, check=False, capture_output=True)
    if p.returncode != 0:
        return None
    out, data, at = {}, p.stdout, 0
    for path in paths:
        end = data.index(b"\n", at)
        header = data[at:end].split()
        if len(header) < 3 or header[1] != b"blob":
            return None
        size = int(header[2])
        text = data[end + 1:end + 1 + size].decode("utf-8", errors="replace")
        at = end + 1 + size + 1
        crate = path.split("/")[1]
        for name, promise, _line, _reg in fmap.lib.tests_in_text(text):
            out.setdefault((crate, name), []).append(promise)
    return out


def entries_at(root, commit, path, kind, promise_key):
    """The entries of a map file of a commit, id -> promise; {} when the
    commit has no such file, None when it cannot be read."""
    data = git_bytes(root, "show", f"{commit}:{path}")
    if data is None:
        exists = git_bytes(root, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
        return {} if exists is not None else None
    try:
        m = tomllib.loads(data.decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    return {str(e.get("id")): e.get(promise_key, "") for e in m.get(kind, [])}


def map_changes(root, base, head):
    """What the change adds to and removes from the test library, the
    function map and the contract map, as Markdown lines; None when one of
    the two commits cannot be read."""
    sides = []
    for commit in (base, head):
        tests = tests_at(root, commit)
        funcs = entries_at(root, commit, "docs/functions.toml", "function", "promise")
        contracts = entries_at(root, commit, "docs/contracts.toml", "contract", "assumes")
        if tests is None or funcs is None or contracts is None:
            return None
        sides.append((tests, funcs, contracts))
    (bt, bf, bc), (ht, hf, hc) = sides
    count = lambda tests: sum(len(v) for v in tests.values())
    L = ["## Tests, functions and contracts", "",
         "The test library, the function map and the contract map are built on the website, not kept in the "
         "repository; this is what the change adds to them or removes from them.", "",
         f"- Tests: {count(bt):,} before, {count(ht):,} after.",
         f"- Functions: {len(bf)} before, {len(hf)} after.",
         f"- Contracts: {len(bc)} before, {len(hc)} after.", ""]
    added = collections.Counter({k: len(v) for k, v in ht.items()}) - collections.Counter({k: len(v) for k, v in bt.items()})
    removed = collections.Counter({k: len(v) for k, v in bt.items()}) - collections.Counter({k: len(v) for k, v in ht.items()})
    for title, which, side in [("Tests added", added, ht), ("Tests removed", removed, bt)]:
        if which:
            L += [f"**{title}:**", "", "| Test | Crate | Promise |", "|---|---|---|"]
            for (crate, name), n in sorted(which.items(), key=lambda x: (x[0][0], x[0][1])):
                for promise in side[(crate, name)][-n:]:
                    L.append(f"| `{name}` | {crate} | {promise.replace('|', '/')} |")
            L.append("")
    for what, b, h in [("Functions", bf, hf), ("Contracts", bc, hc)]:
        rows = ([(i, "added", h[i]) for i in h if i not in b] + [(i, "removed", b[i]) for i in b if i not in h]
                + [(i, "promise changed", h[i]) for i in h if i in b and h[i] != b[i]])
        if rows:
            L += [f"**{what} added, removed or with a changed promise:**", "", "| Id | Change | Promise |", "|---|---|---|"]
            L += [f"| {i} | {change} | {' '.join(str(text).split()).replace('|', '/')} |" for i, change, text in rows]
            L.append("")
    if not (added or removed) and bf == hf and bc == hc:
        L += [NOTHING_LISTED, ""]
    return L


def changed_files(base, head):
    p = subprocess.run(["git", "diff", "--name-only", f"{base}..{head}"], cwd=ROOT, text=True, check=False, capture_output=True)
    if p.returncode != 0:
        return None
    return [l for l in p.stdout.splitlines() if l]


def emit(text):
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a") as fh:
            fh.write(text + "\n")
    print(text)


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    base = sys.argv[1] if len(sys.argv) > 1 else "HEAD~1"
    head = sys.argv[2] if len(sys.argv) > 2 else "HEAD"
    if not base.strip():
        emit(NO_BASE)
        return
    m = tomllib.loads(fmap.MAP.read_text())
    files = changed_files(base, head)
    res = read_results(ROOT / "target" / "test-results.json")
    by_name = {}
    for t in res["tests"]:
        by_name.setdefault(t["test"], []).append(t["results"])

    def state(name):
        rs = by_name.get(name)
        if not rs:
            return "–"
        flat = [x for r in rs for x in r]
        if all(x == "ok" for x in flat):
            return "✅"
        if all(x == "FAILED" for x in flat):
            return "❌"
        return "⚠️ flaky"

    L = ["## What this change touches", ""]
    if files is None:
        L += ["The changed files could not be determined (a new branch or a rewritten history), so every function is listed below.", ""]
        hit = m["function"]
    else:
        L += [f"{len(files)} changed files."]
        hit = fmap.touched(m, files)
    L += [tests_line(res), ""]
    if not hit:
        L += ["No function of SAM is touched: the change is outside the code the function map names (documentation, scripts or CI).", ""]
    else:
        L += ["| Function | Its tests |", "|---|---|"]
        for f in hit:
            tests = f.get("tests", [])
            states = [state(t) for t in tests]
            if f.get("gap"):
                summary = "⚠️ gap: " + f["gap"].split(".")[0]
            elif not tests:
                summary = "no tests"
            elif all(s == "✅" for s in states):
                summary = "✅ its 1 test passes" if len(tests) == 1 else f"✅ all {len(tests)} pass"
            else:
                bad = [f"{t} {s}" for t, s in zip(tests, states) if s != "✅"]
                summary = "; ".join(bad)
            L.append(f"| {f['id']}. {f['promise']} | {summary} |")
        L.append("")
    for kind in ("flaky", "failed"):
        if res[kind]:
            L += [f"**{kind.capitalize()} tests:** " + ", ".join(f"`{t}`" for t in res[kind]), ""]
    changes = map_changes(ROOT, base, head)
    L += changes if changes is not None else [
        "## Tests, functions and contracts", "",
        "What the change adds to the test library, the function map and the contract map could not be read "
        "(a base commit that is not in the history).", ""]
    emit("\n".join(L))


def self_test():
    """The change summary on a made-up repository: a test added, one
    removed and one function's promise changed are listed, and nothing
    else; a contract added, changed or removed is listed; a commit without
    the function map counts as one without functions; a change the summary
    does not compare is not called "no change"; an empty base prints its
    one line and succeeds."""
    import tempfile
    wrong = []
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)

        def git(*args):
            subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", *args],
                           check=True, capture_output=True)

        def write(path, text):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)

        def test(name, doc):
            return f"/// {doc}\n#[test]\nfn {name}() {{}}\n"

        git("init", "-q")
        write("crates/sam-core/src/a.rs", test("kept_test", "Kept.") + test("removed_test", "Removed."))
        write("crates/sam-runner/tests/b.rs", test("moved_test", "Moved."))
        write("docs/functions.toml", '[[function]]\nid = 1\npromise = "Old promise."\n'
                                     '[[function]]\nid = 2\npromise = "Same."\n')
        write("docs/contracts.toml", '[[contract]]\nid = "bwrap"\nassumes = "Bubblewrap runs."\n')
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        write("crates/sam-core/src/a.rs", test("kept_test", "Kept.") + test("added_test", "Added."))
        write("crates/sam-runner/tests/b.rs", "")
        write("crates/sam-runner/tests/c.rs", test("moved_test", "Moved."))
        write("docs/functions.toml", '[[function]]\nid = 1\npromise = "New promise."\n'
                                     '[[function]]\nid = 2\npromise = "Same."\n')
        git("add", "-A")
        git("commit", "-q", "-m", "head")
        lines = map_changes(root, "HEAD~1", "HEAD")
        text = "\n".join(lines or [])
        for want in ["| `added_test` | sam-core | Added. |", "| `removed_test` | sam-core | Removed. |",
                     "| 1 | promise changed | New promise. |", "- Tests: 3 before, 3 after.",
                     "- Functions: 2 before, 2 after.", "- Contracts: 1 before, 1 after."]:
            cases += 1
            if want not in text:
                wrong.append(f"a test added, one removed, a promise changed: no line {want!r} in:\n{text}")
        rows = [line for line in text.splitlines() if line.startswith("| ") and not line.startswith("| Test") and not line.startswith("| Id")]
        cases += 1
        if len(rows) != 3:
            wrong.append(f"a test added, one removed, a promise changed: {len(rows)} rows, not 3 (a moved test is no change): {rows}")
        cases += 1
        if map_changes(root, "0" * 40, "HEAD") is not None:
            wrong.append("a base commit that is not in the history: read as if it were")

        def change(what, wants, base="HEAD~1", head="HEAD", unwanted=()):
            nonlocal cases
            text = "\n".join(map_changes(root, base, head) or ["(could not be read)"])
            for want in wants:
                cases += 1
                if want not in text:
                    wrong.append(f"{what}: no line {want!r} in:\n{text}")
            for bad in unwanted:
                cases += 1
                if bad in text:
                    wrong.append(f"{what}: the line {bad!r} in:\n{text}")

        # A test's promise and a function's tests change, which the summary
        # does not compare: it must say so rather than "nothing changed".
        write("crates/sam-core/src/a.rs", test("kept_test", "Kept, reworded.") + test("added_test", "Added."))
        write("docs/functions.toml", '[[function]]\nid = 1\npromise = "New promise."\n'
                                     '[[function]]\nid = 2\npromise = "Same."\ntests = ["kept_test"]\n')
        git("add", "-A")
        git("commit", "-q", "-m", "not compared")
        change("a test's promise and a function's tests changed", [NOTHING_LISTED],
               unwanted=["No test, function or contract added, removed or changed."])
        write("docs/contracts.toml", '[[contract]]\nid = "bwrap"\nassumes = "Bubblewrap runs, version 0.8."\n'
                                     '[[contract]]\nid = "gtk"\nassumes = "GTK 4 runs."\n')
        git("add", "-A")
        git("commit", "-q", "-m", "contracts")
        change("a contract added and one changed",
               ["| gtk | added | GTK 4 runs. |", "| bwrap | promise changed | Bubblewrap runs, version 0.8. |",
                "- Contracts: 1 before, 2 after."], unwanted=[NOTHING_LISTED])
        write("docs/contracts.toml", '[[contract]]\nid = "gtk"\nassumes = "GTK 4 runs."\n')
        (root / "docs/functions.toml").unlink()
        git("add", "-A")
        git("commit", "-q", "-m", "no function map")
        change("a contract removed, and a head without the function map",
               ["| bwrap | removed | Bubblewrap runs, version 0.8. |", "- Functions: 2 before, 0 after.",
                "| 1 | removed | New promise. |"])
        change("a base without the function map", ["- Functions: 0 before, 2 after.", "| 2 | added | Same. |"],
               base="HEAD", head="HEAD~1")
    env = {k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"}
    p = subprocess.run([sys.executable, "-I", __file__, "", "HEAD"], check=False, capture_output=True, text=True, env=env)
    cases += 1
    if p.returncode != 0 or p.stdout.strip() != NO_BASE:
        wrong.append(f"an empty base: exit {p.returncode}, said {p.stdout.strip()!r} {p.stderr.strip()!r}")
    # The line on the tests: a change's single run names no flaky count,
    # two runs do, and a missing results file says so.
    for res, want in [
        ({"runs": 1, "tests": [{}] * 3, "failed": [], "flaky": []},
         "Tests: 3 ran once; 0 failed. Whether a test is flaky"),
        ({"runs": 2, "tests": [{}] * 3, "failed": ["a t"], "flaky": ["a u"]},
         "Tests: 3 ran 2 times; 1 failed, 1 gave different results between runs (flaky)."),
        ({"runs": 0, "tests": [], "failed": [], "flaky": []}, "Tests: no test results were found"),
        ({"runs": 1, "tests": [], "failed": [], "flaky": []}, "Tests: no test results arrived from this run's parts"),
    ]:
        cases += 1
        if not tests_line(res).startswith(want):
            wrong.append(f"the line on the tests for {res['runs']} runs: {tests_line(res)!r}")
    # What main() reads: a missing results file is no run, so the page says
    # that no results were found; a present one is read as it is.
    with tempfile.TemporaryDirectory() as tmp:
        missing = pathlib.Path(tmp) / "test-results.json"
        cases += 1
        if not tests_line(read_results(missing)).startswith("Tests: no test results were found"):
            wrong.append(f"a missing results file: {tests_line(read_results(missing))!r}")
        missing.write_text(json.dumps({"runs": 2, "tests": [{}] * 2, "failed": [], "flaky": []}))
        cases += 1
        if not tests_line(read_results(missing)).startswith("Tests: 2 ran 2 times; 0 failed"):
            wrong.append(f"a results file of two runs: {tests_line(read_results(missing))!r}")
    if wrong:
        sys.exit("push-summary self-test failed:\n  " + "\n  ".join(wrong))
    print(f"push-summary self-test: {cases} of {cases} right")


if __name__ == "__main__":
    main()
