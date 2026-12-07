### CI runs each test once per change, and the double pass every night

- CI now runs SAM's whole test suite once for each change instead of twice,
  split into two parts that run at the same time on two machines: every
  crate but sam-runner, with sam-runner's library and doc tests, on one;
  sam-runner's integration tests on the other. A change should wait about
  17 minutes for its checks instead of about 25.
- The search for flaky tests, whose answer depends on timing and not only
  on the code, moves to a nightly run on main: there the suite runs twice,
  each pass in its two parts, and a test whose result differs between the
  passes fails the run. Starting CI by hand runs the double pass too. A
  failed nightly run shows red on the Actions page. By GitHub's
  documentation ("Notifications for workflow runs", "Managing GitHub
  Actions notifications"), notifications of a scheduled run go to the
  account that created the workflow, or the one that last changed its
  schedule line, or the one that last re-enabled it, whichever came last;
  that account gets them by mail if it watches the repository and chose
  Email for Actions in its notification settings.
- GitHub may start a nightly run late or drop it under heavy load, and it
  disables a scheduled workflow in a public repository after 60 days
  without activity ("Events that trigger workflows"). A disabled workflow
  is not triggered by anything ("Disabling and enabling a workflow"), so
  CI then likely runs for no push or pull request either, and pull
  requests wait for their checks. "Enable workflow" on the Actions page,
  or `gh workflow enable ci.yml`, turns it back on; a push to a waiting
  pull request, or closing and reopening it, then starts its checks.
- The check that merges the parts fails when a part is missing, comes from
  another run attempt, pass or machine, or is not one of the expected
  ones, and when the split lost a test program: every test program of the
  workspace must be in exactly one part and must have printed its result.
  A nightly run that lost its second pass fails instead of judging one.
- A flaky test is now found the night after it reached main, not on the
  change that adds it. The summary of a change's run says that its tests
  ran once and that the nightly run looks for flaky tests; without a
  results file it says that no test results were found, and when no
  part's results arrived it says so and points to the step that names
  what went wrong.
- The test library is no longer checked by its own step: the website build
  checks that the generated pages build. CI now also runs the self-tests
  of the website, the numbers, the change summary, the weekly summary and
  the early-warning report, with the website build.
