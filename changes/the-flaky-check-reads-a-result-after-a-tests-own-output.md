### SAM's flaky check reads a test's result that comes after stray output

- Text that a test writes straight to the error output can land between
  another test's name and its result when tests run at the same time, so the
  result stands alone on a later line. SAM's flaky check now reads that
  result, so such a test no longer counts as missing from a run and no
  longer fails the check as flaky.
- A waiting test never takes a result that belongs to another test: when
  another test's line, a summary, a new test program, the end of a program
  or the list of failures comes first, it stays without a result, as before.
  When stray text holds both a passing and a failing result word, the test
  counts as failed.
- The record of passed tests per CI machine reads the same way. A test
  whose lone result word is a failure or *ignored* never counts as passed
  there.
