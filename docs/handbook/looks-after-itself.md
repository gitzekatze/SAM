# How SAM looks after itself

SAM depends on a Linux world that keeps changing: Bubblewrap, the kernel,
the desktops, the distributions. Keeping up with that used to need a team.
SAM instead watches itself, finds what changed, names the exact part, and
asks you only where your judgment is needed. This page shows the whole
machine on one page; the other pages explain each part.

## The machine in one picture

```mermaid
flowchart LR
  KN["<b>What SAM knows</b><br/>contract map<br/>function map<br/>keeper.toml"]
  subgraph watch["What watches"]
    direction TB
    CI["CI, every change and every night"]
    EW["Early warning, nightly"]
    UW["Upstream watch, daily and weekly"]
    WU["Weekly upkeep: mutation, fuzzing"]
  end
  subgraph you["Where you come in"]
    direction TB
    PR["Merge a pull request"]
    AP["Approve: owner-approved"]
    IS["Follow an issue's playbook"]
    RL["Sign and publish a release"]
  end
  KN --> watch
  CI --> PR
  CI --> AP
  EW --> IS
  UW --> IS
  WU --> WS["Weekly summary issue"]
```

## What runs without you

| What | When | What it tells you |
|---|---|---|
| **The tests** (logic, sandbox, attacks, window under KDE and GNOME) | every change | a red check names the part: `CHECK FAIL breakout/landlock`, or `CONTRACT BROKEN: …` when the outside world changed |
| **The nightly double pass** (CI on `main`) | every night | every test runs twice; a test that fails, or whose result changes between the runs (a flaky test), fails the run: a red **CI** run on `main` with the event "schedule" on the **Actions** tab. The Weekly summary does not list it; GitHub mails it under the conditions in [How GitHub works for SAM](github.md#ci-the-tests-github-runs-for-you) |
| **The maps** (functions, contracts, test library) | every change | nothing goes into the code without a promise, a test and a contract |
| **The contract verifier** | every pull request | whether a change weakens a promise ("Needs your approval") |
| **The early warning** | every night | a contract broken on a distribution users will get in weeks or months: one issue, closed by itself when it is fixed |
| **The upstream watch** | every day; the contracts every Monday | a newer release of a program SAM ships (xdg-dbus-proxy), labelled `security` too when the release's title or notes contain a CVE number, a GHSA advisory number, the word "security" or a word that starts with "vulnerab", "exploit" or "bypass"; on Mondays also release notes that mention what SAM relies on |
| **The weekly upkeep** | every Saturday | mutation testing of the week's code (changes no test notices, by SAM function) and a long fuzz run with new inputs; all of it, with everything else that stands, in the issue **Weekly summary** |
| **What changed outside** | when a run on `main` fails | the versions and contract states that differ from the last green run |
| **Dependabot** | weekly | updates of SAM's building blocks as pull requests |

## Where you are needed, and why

| Moment | What you do | Why only you |
|---|---|---|
| A pull request is green | merge it | every change to SAM passes you |
| **Needs your approval** is red | read its list; if it is right, set `owner-approved` | it weakens a promise, changes a protected test or adds a dependency: that is a decision, not a check |
| A nightly **CI** run on `main` is red | open it, read the last lines of the red step, and ask Claude with the run's link | until it is fixed it can fail unrelated pull requests (a flaky test by chance, a new security advisory every time), and the Weekly summary does not list it |
| An `early-warning` or `upstream-change` issue opens | follow the contract's playbook ([When something outside SAM changes](outside.md)), or ask Claude with the issue's link | the issue holds everything needed |
| A security report arrives (Security tab) | answer within a week, fix first | it is about users' safety |
| A release is due | `scripts/new-version.sh X.Y.Z`, then publish the draft | only you hold the release key |

## Your weekly routine (about 15 minutes)

1. **GitHub → Issues → Weekly summary:** its top, "Needs your attention",
   lists what needs you this week (or says "Nothing"). An `early-warning` or
   `upstream-change` issue it names says which contract, what was found and
   what to do.
2. **Pull requests:** merge the green ones; for a red "Needs your approval",
   read its summary and decide.
3. **GitHub → Actions → CI**, the runs with the event "schedule": the
   nightly runs of the week are green. A red one means a test on `main`
   failed in both runs, or gave different results in the two (a flaky
   test), or another check failed (for example `deny`, after a new
   security advisory for one of SAM's dependencies), or the run itself
   broke: open it, read the red step's last lines
   and ask Claude with the run's link. No nightly run for several days, CI
   marked as disabled, or pull requests whose checks wait and never start?
   GitHub likely disabled CI after 60 days without activity: turn it back
   on with **Enable workflow** there, then push to each waiting pull
   request, or close and reopen it (see
   [How GitHub works for SAM](github.md#ci-the-tests-github-runs-for-you)).
4. **Security tab:** any report? Then that comes first.
5. Nothing there? SAM is fine. That is the normal week.

## The safety nets

- **Branch protection:** nothing reaches `main` without a pull request and
  eleven green checks, for you too: the tests on Ubuntu 24.04 and 26.04,
  each on Intel/AMD and ARM (`test (ubuntu-24.04)`, `test (ubuntu-24.04-arm)`,
  `test (ubuntu-26.04)`, `test (ubuntu-26.04-arm)`), `sandbox-fedora`,
  `window-flows`, `window-flows-gnome`, `deny`, `lint`, `every-test-ran`
  and "Needs your approval".
- **Tag protection:** only you can start a release.
- **The kill switch:** the repository variable `SAM_AUTOMATION` (`off`,
  `proposals`, `on`) stops every automated workflow at once.
- **Everything fails safe:** when a contract breaks, SAM refuses, falls back
  to less access, or warns; it never quietly gives an app more.

The rules for all automation, and what it may never do, are in
[AUTOMATION.md](../../AUTOMATION.md). How SAM will one day be maintained by a
reusable tool is planned there too (its last phase).
