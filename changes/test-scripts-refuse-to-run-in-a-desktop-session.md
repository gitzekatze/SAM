### The upgrade test and the real-app run refuse to run in a desktop session

- The upgrade test (`tests/upgrade/run.sh`) and the real-app run
  (`tests/real-apps/run.sh` and `tests/real-apps/test-one.sh`) start SAM's
  programs, sandboxes and AppImages on the computer they run on. They now
  run only in a container of its own, or in an account other than root,
  seen without a user namespace, that has no graphical session and no
  session at a seat on that computer (a separate test account, or a
  virtual machine reached over SSH). A toolbox or distrobox container
  shares the computer's processes and home and does not count as a
  container of its own. Anywhere else, and wherever `loginctl` cannot
  tell, they stop with status 2 before they do anything and say why. The
  check is one file, `tests/not-on-a-desktop.sh`, which each of the three
  scripts reads first; the testing guide (`docs/testing.md`) describes it
  under "Where the test scripts run".
- The test of the shipped AppImage (`tests/shipped/in-container.sh`) also
  refuses to run in a toolbox or distrobox container.
- The contributing guide names the right helper for the window tests'
  own session, `tests/gui/session.sh`.
