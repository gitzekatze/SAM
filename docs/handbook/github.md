# How GitHub works for SAM

GitHub keeps SAM's code and history, runs its tests, publishes its releases
and website, and is where people report problems. This page explains each
part in plain words, with what you do and why.

## The repository and its history

The **repository** ("repo") is SAM's folder with its complete history. Every
saved change is a **commit**: a snapshot with a message that says what
changed and why. Commits form a timeline that never gets lost; any old state
can be looked at or brought back.

Your computer has a full copy, the **clone**. You change files there, make
commits, and **push** them to GitHub. **Pull** brings GitHub's newer commits
to your copy.

```sh
git status          # what changed on your computer
git log --oneline   # the newest commits
git pull            # get the newest commits from GitHub
```

Commits show the author's email. SAM's use your private GitHub address
(`…@users.noreply.github.com`), set for this repository with
`git config user.email`, so your real address stays private.

## Branches and pull requests

`main` is the official state of SAM. It is **protected**: nobody, not even
you, can change it directly. Every change goes like this:

1. **A branch:** a copy of `main` under its own name (`git switch -c fix-icon`),
   where the change is made and committed.
2. **Push the branch** to GitHub (`git push -u origin fix-icon`).
3. **A pull request** ("PR"): a page on GitHub that shows the change and asks
   to bring it into `main` (`gh pr create`, or the button GitHub offers).
4. **Checks:** CI tests the change automatically (see below). The PR shows a
   green tick when everything passes.
5. **Merge:** you press *Merge* on the PR page. Now `main` has the change.

**Why:** every change is tested before it reaches `main`, and nobody can
change SAM behind your back. The protection rules: a pull request is
required, and these checks must pass: the tests on Ubuntu 24.04 and 26.04,
each on Intel/AMD and on ARM processors (`test (ubuntu-24.04)`,
`test (ubuntu-24.04-arm)`, `test (ubuntu-26.04)`, `test (ubuntu-26.04-arm)`),
the Fedora sandbox tests, the window tests under KDE and under GNOME, the
dependency check, the linters and the website build (`lint`),
`every-test-ran`, and "Needs your approval"
(AUTOMATION.md); the rules apply to you as admin too, and nobody can
rewrite or delete `main`. A new required check is added in GitHub's
settings (Settings, Branches, the rule for `main`) once the change that
brings it is merged.

## CI: the tests GitHub runs for you

**CI** (continuous integration) runs on every push to `main` and every pull request, on
GitHub's computers, and every night on `main` and when started by hand,
when it runs the tests twice to find flaky ones (see "The nightly run"
below). See it in the **Actions**
tab. Its jobs:

| Job | What it checks |
|---|---|
| **test-part** | on Ubuntu 24.04 and 26.04, each on Intel/AMD and ARM, two machines at the same time: each builds SAM and runs one part of the tests (part 1: every crate but sam-runner, with sam-runner's library and doc tests; part 2: sam-runner's integration tests); at night and when started by hand each part runs twice, as two passes; part 1 also checks the code format and lints, checks the maps and translations, and opens every page of the window |
| **test** | one check per system and processor: merges the parts of test-part (a test that fails or whose program stopped early fails it, and so does a part that failed, left no results, came from another attempt or another machine, and a test program that ran in no part); at night and when started by hand it also compares the two passes (a test that changes its answer between them or is missing from one fails it); for documents alone it checks that every part, and so the file checks, succeeded |
| **sandbox-fedora** | the real sandbox tests (breakout attempts, hostile AppImages, fuzzing) on Fedora |
| **every-test-ran** | every test that did not run in one job ("not here") passed in another |
| **window-flows** | clicks through the window like a person, through the accessibility interface, under KDE's KWin |
| **window-flows-gnome** | the same under GNOME's Mutter |
| **deny** | dependencies: known security problems, licenses, where they come from |
| **changes** | decides whether the change touches code; for documents only, the heavy jobs are skipped |
| **Needs your approval** (workflow *Approval*) | the contract verifier: green unless the change weakens a promise, changes a protected test, adds a dependency or comes from another copy of SAM (a fork); then it waits for your label `owner-approved` |

**Document-only changes are quick:** when a pull request changes only
documents or the website, the build, test, window and sandbox steps are
skipped (text cannot break the code) and the checks finish in about a
minute; the website, the test library and the function map are still
checked. Any change to code runs everything, and so does a change to a
document SAM ships or a test reads (the license list, a document with a
diagram, the guide).

A red cross means something failed: open the run, then the red job, and read
the last lines of the red step. Ask Claude with a link to the run. To try a
run again, use **Re-run all jobs**: "Re-run failed jobs" would repeat only
the parts of the tests that failed, so the `test` checks fail on purpose
and ask for all jobs.

**The nightly run:** a test that passes or fails by chance (a flaky test)
is found at night, not on the change that adds it; a CI run started by
hand runs the tests twice as well. A failed nightly run
is a red **CI** run on `main` with the event "schedule" in the **Actions**
tab; until a flaky test is fixed, it can also fail unrelated pull requests
by chance.

GitHub's documentation ("Notifications for workflow runs", "Managing
GitHub Actions notifications") says who hears of a scheduled run:
notifications go to the account that created the workflow, or the one
that last changed its `schedule` line (in `.github/workflows/ci.yml`), or
the one that last re-enabled it, whichever came last. That account gets
them by mail if it watches the repository and chose **Email** for Actions
in its notification settings (Settings, Notifications, System, Actions);
with "Only notify for failed workflows" it hears only of failed runs.
Look at the **Actions** tab in any case.

GitHub may start a scheduled run late, or drop it when its computers are
busy, and in a public repository it disables a scheduled workflow after
60 days without activity in the repository ("Events that trigger
workflows"). A disabled workflow is not triggered by anything ("Disabling
and enabling a workflow"), so CI then likely runs for no push and no pull
request either: pull requests wait for their checks and cannot be
merged. To turn it back on: **Actions**, **CI** in the list on the left,
**Enable workflow** (or `gh workflow enable ci.yml`). Do it from your own
account, so that the notifications come to you. Then push to a waiting
pull request, or close and reopen it, to start its checks.

More workflows run on their own: **Release** builds and tests the
AppImages when you tag a version, **Pages** publishes the website, **Early
warning** checks SAM's contracts every night on the distributions that come
next, and **Upstream watch** looks every day for a newer release of the
programs SAM ships and reads the release notes of the projects SAM builds
on every week. The last two open issues when something breaks or a new
release must reach SAM; see
[When something outside SAM changes](outside.md).

## Releases

A **release** is a published version with files to download. Versions have
numbers like `0.2.0` (see [Version numbers](../../CONTRIBUTING.md#version-numbers)).
A **tag** marks the commit a version was made from. Making one is described
step by step in [Releasing a version](../releasing.md); one command does most
of it, and publishing stays your click.

## The website

The website (gitzekatze.github.io/SAM) is built from the repository on every
change to `main`, by the **Pages** workflow and `scripts/site.py`. It is
never edited by hand: change the documents in `docs/`, and the website
follows.

## Automation and its checks

What automation may do, what it may never do, the risk class of every
pull request, the contract verifier, protected tests and the kill switch
are in [AUTOMATION.md](../../AUTOMATION.md). In short: a pull request that
weakens a security promise, changes a protected test or adds a dependency
passes only when you set the label **`owner-approved`** on it. Every pull
request shows a check **"Needs your approval"**: green when nothing needs
you; otherwise its summary lists what to look at. To approve: pull request
→ **Labels** (right sidebar) → **owner-approved**. The label counts only
when you set it: after any later change, take it off and set it again.

## Issues, suggestions and security reports

- **Issues** (Issues tab) are bug reports and ideas. The forms ask for what
  is needed, for example a bug report from SAM itself.
- **Pull requests from others** need your merge, like your own. Only accept
  what you understand; ask Claude to review one.
- **Security reports** arrive privately in the **Security** tab
  (*Advisories*). Never discuss them in a public issue. Answer within a week
  ([SECURITY.md](../../SECURITY.md)).
- **Forks:** anyone may copy SAM and publish changed versions under the same
  open license (GPL-3.0). Only this repository is SAM, and only you change it.

## Security features GitHub provides

- **Secret scanning** blocks a push that accidentally contains a password or
  token.
- **Dependabot** warns about dependencies with known security problems and
  proposes updates as pull requests.
- **Private vulnerability reporting**, described above.

## Words used here

| Word | Meaning |
|---|---|
| commit | a saved change with a message |
| push / pull | send commits to GitHub / get commits from GitHub |
| branch | a line of work separate from `main` |
| pull request (PR) | a request to bring a branch into `main`, with its checks |
| merge | bring a pull request into `main` |
| CI | the tests GitHub runs on every change |
| tag | a name for one commit, for example a version |
| release | a published version with its files |
| fork | someone's own copy of SAM on GitHub |
