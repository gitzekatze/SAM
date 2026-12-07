### SAM's maintenance scripts write to GitHub only inside GitHub Actions

- The three scripts that open, update, label, comment on and close issues
  (the weekly summary, the nightly early warning and the upstream watch)
  now make those changes only when GitHub Actions runs them, where GitHub
  sets `GITHUB_ACTIONS` to `true`. Run anywhere else, they would write
  with the GitHub login of whoever runs them; they now stop at their first
  change, before anything is written, and say to use `--dry-run`, which
  still prints what they would change.
- The weekly summary and the early-warning report stop when their results
  folder does not exist or when they are given an option they do not know,
  such as `--help`, before they ask GitHub anything. Before, the weekly
  summary took such an option as its results folder and wrote a summary
  of a week in which nothing had finished.
- Both scripts gain a self-test, and the upstream watch's self-test has
  new cases: a run outside GitHub Actions changes nothing and fails, a run
  inside it writes as before, and a missing folder or an unknown option
  stops the run. Every stand-in for `gh` lives inside the self-test, so
  no self-test reaches GitHub.
