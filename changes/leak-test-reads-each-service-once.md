### SAM's leak test no longer fails by chance after its services ended

- This changes a test of SAM's own test machinery, not SAM itself. The test
  checks that a test process takes its private services (dbus-daemon,
  ssh-agent) along when it is killed.
- The test waited until both services had ended, then read each one's
  state a second time. It failed once in CI, on one runner, although the
  same code passed everywhere else. The likely cause: the second reading
  landed in the short moment in which the service's new parent collects
  it, when Linux shows the process as dead ("X") rather than as a zombie
  ("Z"), and the test counted only a zombie or a missing process as ended.
- The test now reads each service once per round, keeps a service it has
  seen ended as ended, and counts a dead process being collected as ended.
  Only a missing process entry counts as gone; any other error reading it
  fails the test, so a passing read error cannot hide a service that
  outlived its test. Two new small tests check both readings.
