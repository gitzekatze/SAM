#!/usr/bin/env python3
"""The weekly summary (AUTOMATION.md; the automation plan's section 8): one
GitHub issue, labelled "weekly-summary", updated every week instead of a new
one, so the owner sees in one place how SAM's upkeep stands:

  - what needs the owner, at the top (or "Nothing");
  - mutation testing of last week's code, by SAM function;
  - the long fuzz run;
  - whether the function and contract maps pass their checks, and whether
    the documents quote current numbers;
  - pull requests: open ones, and merges and reverts of the week;
  - the outside world: open early-warning and upstream-change issues;
  - the contract coverage; the kill switch.

When something needs the owner, a short comment is added too, so GitHub
notifies them; a quiet week only updates the issue. No AI is involved:
everything here is read from files, git and GitHub.

    scripts/weekly-summary.py RESULTS [--dry-run]
    scripts/weekly-summary.py --self-test   the run on made-up results, with
                                            a stand-in for gh and git

RESULTS holds mutants/ and fuzz/ (each `exit` and `report.txt`; no `exit`
means the part did not finish) and drift.txt (the map checks that fail and
the documents whose quoted numbers are out of date, one per line; empty
when none). A RESULTS folder that does not exist, or an option the script
does not know, stops the run before it asks GitHub anything. Needs gh with
a token that may write issues, except with --dry-run.

It changes GitHub (the label, the issue, the comment) only inside GitHub
Actions, where GitHub sets GITHUB_ACTIONS to `true`: run anywhere else, gh
would write with the login of whoever runs it, so the run stops before it
reads GitHub. --dry-run prints those changes anywhere. This prevents
accidents, not deliberate use: anything that sets GITHUB_ACTIONS to `true`
passes the check.
"""
import contextlib
import datetime
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LABEL = "weekly-summary"
TITLE = "Weekly summary"


def require_actions():
    """Stops the run unless GitHub Actions runs it (GITHUB_ACTIONS is
    exactly `true`, which GitHub sets in every step of a workflow). It
    prevents accidents, not deliberate use: anything that sets
    GITHUB_ACTIONS to `true` passes it, so it is no permission check.
    main() calls it once before any GitHub access, and gh() again before
    each change."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("weekly-summary: refusing to change anything on GitHub outside GitHub Actions "
                 "(GITHUB_ACTIONS is not `true`). Run it with --dry-run to see what it would change.")


def gh(*args, dry, read=False):
    """Runs gh; with --dry-run, reading still happens when gh works here.
    A change (read=False) runs only inside GitHub Actions."""
    if dry and not read:
        print("  gh", " ".join(a if len(a) < 60 else a[:57] + "..." for a in args))
        return ""
    if not read:
        require_actions()
    r = subprocess.run(["gh", *args], check=False, capture_output=True, text=True)
    if r.returncode != 0:
        if dry:
            return ""
        raise SystemExit(f"gh {' '.join(args[:2])} failed: {r.stderr.strip()}")
    return r.stdout


def part(results, name):
    """(exit code or None when it did not finish, its report)."""
    d = results / name
    text = (d / "report.txt").read_text(errors="replace") if (d / "report.txt").exists() else ""
    code = (d / "exit").read_text().strip() if (d / "exit").exists() else None
    return (int(code or "1") if code is not None else None), text


def tail(text, n):
    lines = [l for l in text.splitlines() if l.strip()]
    return "\n".join(lines[-n:]) or "(no output)"


def mutation(results, attention):
    code, text = part(results, "mutants")
    if code is None:
        attention.append("The mutation run did not finish (time limit or a broken setup).")
        state = "did not finish"
    elif "NOT TRUE" in text or "unchanged code fails" in text:
        attention.append("The mutation run is not true: a test fails without any change. Make it pass first.")
        state = "not true"
    elif code != 0:
        attention.append(f"The mutation run ended with exit code {code}.")
        state = f"exit {code}"
    elif "No Rust code changed" in text:
        state = "no Rust code changed this week"
    elif "missed (" in text and " 0 missed (" not in text:
        attention.append("Last week's code has changes no test notices (each needs a test or a written reason).")
        state = "changes no test notices"
    else:
        state = "every change caught"
    return f"**{state}**\n\n```\n{tail(text, 40)}\n```"


def fuzz(results, attention):
    code, text = part(results, "fuzz")
    if code is None:
        attention.append("The long fuzz run did not finish.")
        state = "did not finish"
    elif code != 0:
        attention.append("The fuzzer found an input that crashes a parser (the input is in the run's artifact fuzz-crashes; make it a regression test).")
        state = "a crash"
    else:
        state = "no crash"
    first = text.splitlines()[0] if text.strip() else ""
    return f"**{state}** {first}\n\n```\n{tail(text, 12)}\n```"


def drift(results, attention):
    f = results / "drift.txt"
    if not f.exists():
        return "not checked"
    files = [l for l in f.read_text().splitlines() if l.strip()]
    if not files:
        return "up to date"
    attention.append("A map check fails, or documents quote out-of-date numbers: " + ", ".join(files)
                     + " (fix what a named check reports, or run scripts/facts.py; see CONTRIBUTING).")
    return "out of date: " + ", ".join(f"`{x}`" for x in files)


def pulls(dry):
    week_ago = (datetime.date.today() - datetime.timedelta(days=7)).isoformat()
    opened = json.loads(gh("pr", "list", "--state", "open", "--limit", "50", "--json", "number,title,author",
                           dry=dry, read=True) or "[]")
    merged = json.loads(gh("pr", "list", "--state", "merged", "--search", f"merged:>={week_ago}", "--limit", "50",
                           "--json", "number,title", dry=dry, read=True) or "[]")
    out = [f"Open: {len(opened)}"]
    out += [f"- #{p['number']} {p['title']} ({p['author']['login']})" for p in opened]
    out += [f"\nMerged in the last 7 days: {len(merged)}"]
    out += [f"- #{p['number']} {p['title']}" for p in merged]
    reverts = subprocess.run(["git", "-C", str(ROOT), "log", "--since=7.days", "--oneline", "--grep=^Revert"],
                             check=False, capture_output=True, text=True).stdout.strip()
    out += ["\nReverts on main in the last 7 days: " + (str(len(reverts.splitlines())) if reverts else "none")]
    return "\n".join(out)


def outside(attention, dry):
    lines = []
    for label, what in [("early-warning", "Early warning (upcoming distributions)"), ("upstream-change", "Upstream watch")]:
        issues = json.loads(gh("issue", "list", "--label", label, "--state", "open", "--limit", "50",
                               "--json", "number,title", dry=dry, read=True) or "[]")
        lines.append(f"{what}: {len(issues)} open" + "".join(f"\n- #{i['number']} {i['title']}" for i in issues))
        if issues:
            attention.append(f"{len(issues)} open {label} issue(s).")
    return "\n".join(lines)


def contracts():
    cs = tomllib.loads((ROOT / "docs/contracts.toml").read_text()).get("contract", [])
    full = sum(1 for c in cs if c.get("coverage") == "full")
    return f"{len(cs)} contracts: {full} fully tested, {len(cs) - full} partly (https://gitzekatze.github.io/SAM/maintain/contracts.html)"


def body(results, dry):
    attention = []
    week = datetime.date.today().isocalendar()
    sections = [
        ("Mutation testing of last week's code", mutation(results, attention)),
        ("Long fuzz run", fuzz(results, attention)),
        ("Maps and quoted numbers", drift(results, attention)),
        ("Pull requests", pulls(dry)),
        ("The outside world", outside(attention, dry)),
        ("Contracts", contracts()),
        ("Kill switch", f"`SAM_AUTOMATION` = `{os.environ.get('SAM_AUTOMATION') or 'not set (like proposals)'}`"),
    ]
    text = f"# Week {week[1]} of {week[0]}\n\n## Needs your attention\n\n"
    text += "\n".join(f"- {a}" for a in attention) if attention else "Nothing."
    for title, content in sections:
        text += f"\n\n## {title}\n\n{content}"
    text += ("\n\n_Updated every week by .github/workflows/upkeep.yml (scripts/weekly-summary.py). "
             "Not collected yet: flaky tests and automation spending (they come with the proposal jobs after the beta)._\n")
    return text, attention


def run_main(argv, actions="true", issues=(), make=None):
    """main() for the self-test. A stand-in replaces every program it
    starts (gh and git), so nothing reaches GitHub, and PATH is empty
    meanwhile, so a program the stand-in missed is not found either.
    GITHUB_ACTIONS is set to `actions` (None: not set) in this process's
    own environment and put back afterwards. `make(folder)` fills a
    results folder, whose path replaces RESULTS in `argv`. Returns the exit
    code, the message it stopped with, and gh's calls."""
    out = {"code": 0, "message": "", "gh": []}

    def fake_run(cmd, **kwargs):
        if cmd[0] == "gh":
            out["gh"].append(tuple(cmd[1:]))
        text = ""
        if cmd[0] == "gh" and cmd[2:3] == ["list"]:
            text = json.dumps(list(issues)) if cmd[1:5] == ["issue", "list", "--label", LABEL] else "[]"
        elif cmd[0] == "gh" and cmd[1:3] == ["issue", "create"]:
            text = "https://github.com/example/example/issues/5\n"
        return subprocess.CompletedProcess(cmd, 0, text, "")

    saved = (subprocess.run, sys.argv, os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"))
    with tempfile.TemporaryDirectory() as tmp:
        results = pathlib.Path(tmp, "results")
        if make:
            results.mkdir()
            make(results)
        subprocess.run = fake_run
        sys.argv = ["weekly-summary.py", *(str(results) if a == "RESULTS" else a for a in argv)]
        os.environ["PATH"] = tmp
        if actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = actions
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
        except SystemExit as e:
            out["code"] = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
            out["message"] = e.code if isinstance(e.code, str) else ""
        finally:
            subprocess.run, sys.argv = saved[0], saved[1]
            for name, value in (("GITHUB_ACTIONS", saved[2]), ("PATH", saved[3])):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
    return out


def gh_alone(actions, *args):
    """gh() itself, called for a change as code that skips main()'s check
    would, with GITHUB_ACTIONS set to `actions` (None: not set) in this
    process's own environment. A stand-in replaces the program gh and PATH
    is empty meanwhile. Returns the message it stopped with ("" when it
    did not stop) and the programs it started."""
    calls = []
    saved = (subprocess.run, os.environ.get("GITHUB_ACTIONS"), os.environ.get("PATH"))
    subprocess.run = lambda cmd, **kwargs: calls.append(tuple(cmd)) or subprocess.CompletedProcess(cmd, 0, "", "")
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["PATH"] = tmp
        if actions is None:
            os.environ.pop("GITHUB_ACTIONS", None)
        else:
            os.environ["GITHUB_ACTIONS"] = actions
        stopped = ""
        try:
            gh(*args, dry=False)
        except SystemExit as e:
            stopped = str(e.code)
        finally:
            subprocess.run = saved[0]
            for name, value in (("GITHUB_ACTIONS", saved[1]), ("PATH", saved[2])):
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value
    return stopped, calls


def self_test():
    def week(results, fuzz_done=True):
        """Made-up results: every part finished and green, except the fuzz
        run when `fuzz_done` is false (which needs the owner)."""
        for name in ("mutants", "fuzz") if fuzz_done else ("mutants",):
            (results / name).mkdir()
            (results / name / "exit").write_text("0\n")
            (results / name / "report.txt").write_text("Result: 0 missed (12 caught)\n")
        (results / "drift.txt").write_text("")

    def changes(out):
        """gh's calls that change something (all but the lists)."""
        return [c[:3] if c[:2] == ("issue", "edit") or c[:2] == ("issue", "comment") else c[:2]
                for c in out["gh"] if c[1:2] != ("list",)]

    alone_out = gh_alone(None, "label", "create", LABEL)
    alone_in = gh_alone("true", "label", "create", LABEL)
    quiet = run_main(["RESULTS"], make=week)
    attention = run_main(["RESULTS"], make=lambda r: week(r, fuzz_done=False), issues=[{"number": 169}])
    outside = run_main(["RESULTS"], actions=None, make=lambda r: week(r, fuzz_done=False), issues=[{"number": 169}])
    not_true = run_main(["RESULTS"], actions="1", make=week)
    dry = run_main(["RESULTS", "--dry-run"], actions=None, make=week)
    missing = run_main(["RESULTS"])
    help_option = run_main(["--help"])
    unknown_after = run_main(["RESULTS", "--verbose"], make=week)
    nothing = run_main([])
    two = run_main(["RESULTS", "RESULTS"], make=week)
    cases = [
        # Inside GitHub Actions the run writes as before.
        # gh() checks each change itself too, for code that skips main().
        ("gh() itself refuses a change outside Actions",
         (alone_out[0] != "", "--dry-run" in alone_out[0], alone_out[1]), (True, True, [])),
        ("gh() itself makes a change inside Actions", (alone_in[0], len(alone_in[1])), ("", 1)),
        ("Actions, a quiet week: the label and a new issue, no comment",
         (quiet["code"], changes(quiet)), (0, [("label", "create"), ("issue", "create")])),
        ("Actions, a week that needs the owner: the issue is updated and a comment added",
         (attention["code"], changes(attention)),
         (0, [("label", "create"), ("issue", "edit", "169"), ("issue", "comment", "169")])),
        # Anywhere else it changes nothing and fails, naming --dry-run.
        ("outside Actions: nothing changes on GitHub", changes(outside), []),
        ("outside Actions: the run stops before it reads GitHub or git", outside["gh"], []),
        ("outside Actions: the run fails and names --dry-run",
         (outside["code"] != 0, "--dry-run" in outside["message"], "GITHUB_ACTIONS" in outside["message"]),
         (True, True, True)),
        ("GITHUB_ACTIONS other than `true`: nothing changes, the run fails",
         (not_true["code"] != 0, changes(not_true)), (True, [])),
        ("a dry run outside Actions changes nothing and succeeds", (dry["code"], changes(dry)), (0, [])),
        # A missing folder or an unknown option stops the run before gh.
        ("a missing results folder stops the run before gh",
         (missing["code"] != 0, "does not exist" in missing["message"], missing["gh"]), (True, True, [])),
        ("--help is an unknown option and stops the run before gh",
         (help_option["code"] != 0, "unknown option --help" in help_option["message"], help_option["gh"]),
         (True, True, [])),
        ("an unknown option after the folder stops the run before gh",
         (unknown_after["code"] != 0, "unknown option --verbose" in unknown_after["message"], unknown_after["gh"]),
         (True, True, [])),
        ("no results folder named stops the run before gh", (nothing["code"] != 0, nothing["gh"]), (True, [])),
        ("two results folders stop the run before gh", (two["code"] != 0, two["gh"]), (True, [])),
    ]
    wrong = [(name, got, want) for name, got, want in cases if got != want]
    for name, got, want in wrong:
        print(f"FAIL {name}: {got!r} != {want!r}")
    print(f"weekly-summary self-test: {len(cases) - len(wrong)} of {len(cases)} right")
    sys.exit(1 if wrong else 0)


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    args = [a for a in sys.argv[1:] if a != "--dry-run"]
    dry = "--dry-run" in sys.argv
    unknown = [a for a in args if a.startswith("-")]
    if unknown:
        sys.exit(f"weekly-summary: unknown option {unknown[0]} (it knows --dry-run and --self-test)\n{__doc__}")
    if len(args) != 1:
        sys.exit(__doc__)
    results = pathlib.Path(args[0])
    if not results.is_dir():
        sys.exit(f"weekly-summary: the results folder {results} does not exist or is not a folder")
    if not dry:
        require_actions()
    text, attention = body(results, dry)
    if dry:
        print(text)
    gh("label", "create", LABEL, "--color", "0E8A16", "--force",
       "--description", "SAM's weekly upkeep summary, updated every week", dry=dry)
    listed = gh("issue", "list", "--label", LABEL, "--state", "open", "--limit", "5", "--json", "number", dry=dry)
    existing = [i["number"] for i in json.loads(listed)] if listed else []
    if existing:
        gh("issue", "edit", str(existing[0]), "--body", text, dry=dry)
        number = str(existing[0])
    else:
        out = gh("issue", "create", "--title", TITLE, "--label", LABEL, "--body", text, dry=dry)
        number = out.strip().rsplit("/", 1)[-1] if out else "?"
    if attention:
        gh("issue", "comment", number, "--body",
           "This week needs your attention:\n\n" + "\n".join(f"- {a}" for a in attention), dry=dry)
    print(f"weekly summary: {len(attention)} item(s) need attention")


if __name__ == "__main__":
    main()
