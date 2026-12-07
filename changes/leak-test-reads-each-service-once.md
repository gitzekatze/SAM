### SAM's leak test no longer fails by chance after its services ended

Nothing changes for users; this is a test of SAM's test machinery.

- The test that checks that a test process takes its private services
  (dbus-daemon, ssh-agent) along when it is killed waited until both
  services had ended, then read each one's state a second time. That
  second reading could land in the short moment in which the service's
  new parent collects it, when Linux shows the process as dead ("X")
  rather than as a zombie ("Z"), and the test failed although both
  services had ended. It failed this way once in CI, on one runner.
- The test now reads each service once per round and counts a service it
  has seen ended as ended. A dead process being collected counts as ended,
  as a zombie does; a new small test checks how a process's state is read.
