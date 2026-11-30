### SAM's flaky check reads a test's result that comes after the test's own output

- A test that writes straight to the error output can put its own text
  between its name and its result, so the result stands alone on a later
  line. SAM's flaky check now reads that result, so such a test no longer
  counts as missing from a run and no longer fails the check as flaky.
- A waiting test never takes a result that belongs to another test: when
  another test's line, a summary, a new test program or the end of a
  program comes first, it stays without a result, as before.
- The record of passed tests per CI machine reads the same way, so a test
  that passed with its own output in between counts as passed there.
