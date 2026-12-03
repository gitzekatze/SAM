### CI runs the two passes of the tests side by side

- CI still runs SAM's whole test suite twice on each system and processor,
  to catch tests whose answer depends on timing, but the two passes now run
  at the same time on two machines instead of one after the other. A run's
  test checks finish in about 17 to 26 minutes instead of 27 to 45; on
  Ubuntu 26.04 the old job had come close to its 45-minute limit.
- A short job per system and processor compares the two passes, under the
  same check names as before, and judges them by the same rule: a test
  that fails, differs between the passes, is missing from one, or whose
  program stopped early fails the run. A pass that failed, was cancelled
  or left no results fails it too. For a change to documents alone, the
  same checks fail when a file check of the first pass failed.
- To run CI again, re-run all jobs: re-running only the failed jobs would
  repeat one pass alone, so the test checks fail and ask for all jobs.
- The checks that need to run only once (formatting, Clippy, the window
  smoke test, the generated documents and translations) run with the first
  pass only.
