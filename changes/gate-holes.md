### CI fails when a test program crashes

- The test runner in CI fails when a test program crashes before it ends,
  or when cargo reports an error without a failed test. Before, only the
  per-test lines counted, so a crash stayed green. It also keeps each
  test's program name again with current cargo.
- A network test that failed about one run in three now picks its port
  outside the range pasta never forwards.
