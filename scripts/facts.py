#!/usr/bin/env python3
"""SAM's numbers, computed from the repository, and kept current in the
documents that quote them.

    python3 scripts/facts.py            write the numbers into the documents
    python3 scripts/facts.py --check    fail if a document quotes an old number
    python3 scripts/facts.py --list     print every number and where it comes from
    python3 scripts/facts.py --self-test   checks the report reading with made-up reports

A document quotes a number as  <!-- fact:NAME -->VALUE<!-- /fact -->.
GitHub shows only VALUE, and the website renders the same text, so README,
docs and website always agree. A number is never typed by hand: when its
source changes, this script (and CI with --check) brings every quote along.

Sources:
  tests, regression_tests   the test functions in crates/ (scripts/test-library.py)
  functions                 docs/functions.toml
  languages                 po/LINGUAS, plus English
  apps_*                    the newest docs/reports/real-apps-*.md (its "Total" line)
  mutants_*                 the newest docs/reports/mutants-*.md (its result table)

A measured number is quoted with the day and the commit it was measured on
(apps_date and apps_commit, mutants_date and mutants_commit): the date from
the report's file name, the commit from its own text ("`main` at <commit>").
A report that names no commit stops this script with the report's name, so a
new report cannot slip in undated.
"""
import importlib.util
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Documents that may quote facts. Generated documents get their numbers from
# their own generators, which import this module.
DOCUMENTS = ["README.md", "CONTRIBUTING.md", "SECURITY.md", *sorted(str(p.relative_to(ROOT)) for p in (ROOT / "docs").rglob("*.md")
                                                                if "reports" not in p.parts)]
FACT = re.compile(r"(<!-- fact:([a-z_]+) -->)(.*?)(<!-- /fact -->)", re.S)

spec = importlib.util.spec_from_file_location("test_library", ROOT / "scripts" / "test-library.py")
lib = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lib)


def newest(pattern):
    found = sorted((ROOT / "docs" / "reports").glob(pattern))
    return found[-1] if found else None


def number(text):
    return int(text.replace(",", "").replace(" ", ""))


def fmt(n):
    return f"{n:,}"


def shown(path):
    """The report's name as the documents and messages show it."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def report_date(path):
    """The day a report was made, from its file name."""
    return re.search(r"(\d{4}-\d\d-\d\d)", path.name).group(1)


def report_commit(path, text):
    """The commit a report's run measured, from its own text ("`main` at
    707cdd3"). A report that names none, or names two different commits
    this way, stops the script (fail closed): a measured number is shown
    only with the commit it was measured on, never with another run's."""
    found = re.findall(r"`main` at\s+`?([0-9a-f]{7,40})\b", text)
    if not found:
        sys.exit(f"{shown(path)}: the report names no commit (\"`main` at <commit>\"); "
                 "its numbers cannot be quoted without the commit they were measured on")
    longest = max(found, key=len)
    if any(not longest.startswith(c) for c in found):
        sys.exit(f"{shown(path)}: the report names more than one commit as \"`main` at <commit>\" "
                 f"({', '.join(dict.fromkeys(found))}); name the earlier run's commit another way, "
                 "so that the measured one is clear")
    return found[0]


def apps_facts(path):
    """The facts of a real-app report."""
    text = path.read_text()
    line = re.search(r"^\*\*Total:\*\*(.*)$", text, re.M).group(1)
    get = lambda label: number(re.search(rf"(\d[\d,]*) {label}", line).group(1))
    total, ok, repaired, failed, refused = (get("AppImages"), get("start with SAM's recommendation"),
                                            get("start after one repair step"), get("do not start"),
                                            get("turned away"))
    src = shown(path)
    return {
        "apps_total": (fmt(total), src),
        "apps_start": (fmt(ok + repaired), src),
        "apps_start_unchanged": (fmt(ok), src),
        "apps_repaired": (fmt(repaired), src),
        "apps_fail": (fmt(failed), src),
        "apps_refused": (fmt(refused), src),
        "apps_date": (report_date(path), src),
        "apps_commit": (report_commit(path, text), src),
    }


def mutants_facts(path):
    """The facts of a mutation-testing report."""
    text = path.read_text()
    row = lambda label: number(re.search(rf"^\| {label}[^|]*\| ([\d,]+) \|", text, re.M).group(1))
    # "Mutants in the four crates" (full runs) or "Mutants in the code
    # changed since …" (a run on changed code): the first row.
    total, missed = row("Mutants in the"), row("Missed")
    src = shown(path)
    f = {
        "mutants_tested": (fmt(total), src),
        "mutants_missed": (fmt(missed), src),
        "mutants_missed_percent": (f"{100 * missed / total:.1f} %", src),
    }
    stated = re.search(r"\*\*([\d.]+ %) of the buildable changes were caught", text)
    if stated:
        f["mutants_caught_percent"] = (stated.group(1), src)
    f["mutants_report"] = (path.name.removesuffix(".md"), src)
    f["mutants_date"] = (report_date(path), src)
    f["mutants_commit"] = (report_commit(path, text), src)
    return f


def compute():
    """Every fact as (value, source)."""
    f = {}
    tests = regression = 0
    for crate in lib.PARTS:
        for p in sorted((ROOT / "crates" / crate).rglob("*.rs")):
            for _name, _promise, _line, reg in lib.tests_in(p):
                tests += 1
                regression += bool(reg)
    f["tests"] = (fmt(tests), "test functions in crates/")
    f["regression_tests"] = (fmt(regression), "tests marked as regression tests")
    funcs = tomllib.loads((ROOT / "docs/functions.toml").read_text())["function"]
    f["functions"] = (fmt(len(funcs)), "docs/functions.toml")
    f["languages"] = (str(len((ROOT / "po/LINGUAS").read_text().split()) + 1), "po/LINGUAS plus English")

    apps = newest("real-apps-*.md")
    if apps:
        f.update(apps_facts(apps))
    mut = newest("mutants-*.md")
    if mut:
        f.update(mutants_facts(mut))
    return f


def update(text, facts, where):
    """The document with every quoted fact set to its current value."""
    def put(m):
        name = m.group(2)
        if name not in facts:
            sys.exit(f"{where}: unknown fact '{name}' (known: {', '.join(sorted(facts))})")
        return f"{m.group(1)}{facts[name][0]}{m.group(4)}"
    return FACT.sub(put, text)


def self_test():
    """The report reading on made-up reports: a report that names its
    commit yields it, one that names none or two different ones stops with
    the report's name."""
    import tempfile
    apps = ("# Real AppImages in SAM (2099-01-02)\n\n"
            "**Total:** 10 AppImages; 6 start with SAM's recommendation; 1 start after one repair step; "
            "2 do not start; 1 turned away (built for another processor).\n\n")
    mutants = ("# Mutation testing (2099-01-03)\n\n"
               "| What | Count |\n|---|---|\n| Mutants in the four crates | 1,000 |\n| Missed | 100 |\n\n"
               "**90.0 % of the buildable changes were caught**\n")
    since = "The same AppImages (`main` at 707cdd3; the earlier one on 05b5875).\n"
    wrong = []
    cases = 0
    with tempfile.TemporaryDirectory() as tmp:
        folder = pathlib.Path(tmp)

        def write(name, text):
            path = folder / name
            path.write_text(text)
            return path

        def stops(read, path):
            try:
                read(path)
            except SystemExit as e:
                return str(e.code)
            return None

        with_commit = write("real-apps-2099-01-02.md", apps + since)
        got = apps_facts(with_commit)
        for name, want in [("apps_commit", "707cdd3"), ("apps_date", "2099-01-02"), ("apps_start", "7"),
                           ("apps_total", "10")]:
            cases += 1
            if got[name][0] != want:
                wrong.append(f"real-app report with a commit: {name} is {got[name][0]!r}, not {want!r}")
        m = write("mutants-2099-01-03.md", "On `main` at\n1234abcd, the run.\n\n" + mutants)
        got = mutants_facts(m)
        for name, want in [("mutants_commit", "1234abcd"), ("mutants_date", "2099-01-03"),
                           ("mutants_tested", "1,000"), ("mutants_caught_percent", "90.0 %")]:
            cases += 1
            if got[name][0] != want:
                wrong.append(f"mutation report with a commit: {name} is {got[name][0]!r}, not {want!r}")
        for read, name, text in [(apps_facts, "real-apps-2099-01-04.md", apps + "Made on 05b5875.\n"),
                                 (mutants_facts, "mutants-2099-01-05.md", mutants + "On main at 1234abcd.\n")]:
            cases += 1
            said = stops(read, write(name, text))
            if said is None or name not in said or "names no commit" not in said:
                wrong.append(f"{name} without `main` at <commit>: did not stop with its name ({said!r})")
        # An earlier run's commit named first, in the same form, must not be read as the measured one.
        two = "Since the run on `main` at 05b5875, this run (`main` at 707cdd3) found more.\n"
        for read, name, text in [(apps_facts, "real-apps-2099-01-06.md", apps + two),
                                 (mutants_facts, "mutants-2099-01-07.md", two + mutants)]:
            cases += 1
            said = stops(read, write(name, text))
            if said is None or name not in said or "more than one commit" not in said:
                wrong.append(f"{name} with two commits as `main` at <commit>: did not stop with its name ({said!r})")
        # The same commit named twice, once in full, is one commit.
        cases += 1
        same = write("real-apps-2099-01-08.md", apps + since + "Built from `main` at 707cdd3abcdef.\n")
        if apps_facts(same)["apps_commit"][0] != "707cdd3":
            wrong.append("a report naming one commit twice: not read as that commit")
    if wrong:
        sys.exit("facts self-test failed:\n  " + "\n  ".join(wrong))
    print(f"facts self-test: {cases} of {cases} right")


def main():
    if "--self-test" in sys.argv:
        self_test()
        return 0
    facts = compute()
    if "--list" in sys.argv:
        for name, (value, src) in sorted(facts.items()):
            print(f"{name:26} {value:>10}  {src}")
        return 0
    stale = []
    for doc in DOCUMENTS:
        path = ROOT / doc
        if not path.exists():
            continue
        old = path.read_text()
        for n, line in enumerate(old.splitlines(), 1):
            if line.lstrip().startswith("<!-- fact:"):
                sys.exit(f"{doc}:{n}: a line must not start with a fact; Markdown would end the paragraph or list there")
        new = update(old, facts, doc)
        if new != old:
            stale.append(doc)
            if "--check" not in sys.argv:
                path.write_text(new)
    if "--check" in sys.argv and stale:
        print("These documents quote old numbers; run python3 scripts/facts.py:")
        for doc in stale:
            print(f"  {doc}")
        return 1
    if stale:
        print("updated: " + ", ".join(stale))
    return 0


if __name__ == "__main__":
    sys.exit(main())
