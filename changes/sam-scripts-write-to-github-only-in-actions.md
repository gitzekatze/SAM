### SAM's maintenance scripts write to GitHub only inside GitHub Actions

- The three scripts that open, update, label, comment on and close issues
  (the weekly summary, the nightly early warning and the upstream watch)
  now make those changes only when GitHub Actions runs them, where GitHub
  sets `GITHUB_ACTIONS` to `true`. Run anywhere else, they would write
  with the GitHub login of whoever runs them; they now stop before they
  read or change anything on GitHub, and say to use `--dry-run`, which
  still prints what they would change. Each change is checked once more
  just before it is made. The check prevents accidents, not deliberate
  use: anything that sets `GITHUB_ACTIONS` to `true` passes it.
- The weekly summary and the early-warning report stop before they ask
  GitHub anything when their results folder does not exist, when they are
  given an option they do not know, such as `--help`, when they are given
  no results folder or more than one, and, for the early-warning report,
  when `--previous` names no folder. Before, the weekly summary took such
  an option as its results folder and wrote a summary of a week in which
  nothing had finished.
- The upstream watch stops before it reads or changes anything when it is
  given an option it does not know. Before, it ignored a mistyped option,
  so a typo in `--shipped-only` ran both of its parts.
- The weekly summary and the early-warning report gain a self-test, and
  the upstream watch's self-test has new cases: a run outside GitHub
  Actions reads and changes nothing and fails, a run inside it writes as
  before, and a missing folder or an unknown option stops the run. Every
  stand-in for `gh` lives inside the self-test, so no self-test reaches
  GitHub.
