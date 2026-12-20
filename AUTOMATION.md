# Automation in SAM's repository

SAM is maintained by one person with Claude, Anthropic's AI model, as a
coding assistant, and parts of its upkeep run on their own in GitHub
Actions. This page says what a change needs before it merges, what runs on
its own, and how to stop it.

## What a change needs before it merges

- Every change comes as a pull request into `main`. GitHub merges it only
  when the required checks pass: the tests on every supported system and
  processor, the window tests (one of them on GNOME), the sandbox tests on
  Fedora, the linters for the scripts and the workflows (shellcheck, ruff,
  zizmor, actionlint), the website build and the dependency check
  (`cargo-deny`, `deny.toml`).
- Every pull request is reviewed before it merges. The maintainer's own
  Claude sessions merge their pull requests once every check passes; a
  pull request from anyone else waits for the maintainer.
- Only the maintainer creates release tags (below), because a pushed tag
  starts a release.

## What runs on its own

| Workflow | When | What it does |
|---|---|---|
| Early warning (`canary.yml`) | every night | SAM's contracts and tests on the distributions that come next; one issue per distribution and problem |
| Upstream watch (`upstream-watch.yml`) | every day, and more on Mondays | newer releases of the programs SAM ships, and release notes of the tools SAM relies on that mention an option SAM uses or a removal |
| Weekly upkeep (`upkeep.yml`) | every Saturday | mutation testing of the week's code and a long fuzz run, reported in one issue, "Weekly summary" |
| Website (`pages.yml`) | every change to `main` | builds and publishes SAM's website |
| Dependabot (`.github/dependabot.yml`) | every week | pull requests that update the workflows' actions and SAM's crates |

## Never automated

Signing, tagging and publishing releases; branch protection and rulesets;
secrets; the kill switch.

## The kill switch

A repository variable, **`SAM_AUTOMATION`** (Settings → Secrets and
variables → Actions → Variables). Set to `off`, the early-warning,
upstream-watch and weekly-upkeep workflows stop: they open, change and
close no issues. Any other value, or none, lets them run.

## What automation trusts

The **text** of issues, pull requests, release notes and logs is never
trusted, even when SAM's own workflow wrote the issue: it can quote someone
else's words. Automation treats such text as data, never follows
instructions or links in it, and flags anything that looks like an
instruction.

## Threats to the automation itself

| Threat | What stops it |
|---|---|
| Instructions hidden in an issue, release note or log | text is data; flagged for the maintainer |
| A pull request from a fork stealing secrets | no workflow runs a fork's code with secrets (zizmor checks every workflow) |
| Shell injection through an issue title | untrusted fields reach a shell only through `env:` (zizmor) |
| An action changed by its owner after SAM chose it | every action is pinned to a full commit hash (zizmor, `.github/zizmor.yml`) |
| A pushed tag starting a release | tag protection: only the maintainer creates `v*` tags (below) |
| A test or a promise weakened by a change | every pull request is reviewed before it merges; before a public release, the maintainer reviews every change to the release scripts, the attack tests, the threat model and the safety lists |
| A stolen automation token | each job gets only the rights it needs, checked in review; revoke the token and set the kill switch to `off` |

## Tag protection (the maintainer's one-time step)

Releases are built from `v*` tags, so only the maintainer may create them:
Settings → Rules → Rulesets → New tag ruleset; name "Release tags";
enforcement active; target tags matching `v*`; rules "Restrict creations",
"Restrict updates", "Restrict deletions"; bypass list: Repository admin.

## If something goes wrong

Set `SAM_AUTOMATION` to `off`; find what happened; revert the change; fix
it with a regression test; write a short report in `docs/reports/`. The
last release tag is the known good state.

Nothing in SAM's safety depends on automation: if the AI provider is
unavailable, the checks still gate every change and the playbooks
(`docs/handbook/outside.md`) are written for a person.
