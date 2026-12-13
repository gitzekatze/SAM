### SAM's list of functions says what the sandbox check proves

- The short promise of the sandbox check in the list of SAM's functions
  now says what the check proves: that the sandbox matches the start's
  plan, within the settings and SAM's own rules. An independent model
  double-checks the plan against the settings in SAM's tests and on SAM's
  test computers, not on yours, so unusual homes on users' computers are
  not double-checked. Before, the promise said that the check confirms
  that every setting applies, which says more than the check proves since
  it takes its expectations from the start's plan. The README and the
  guide say the same about *Test* and `sam-jail verify`.
- The threat model now says that the app page also names a granted user
  folder the start refuses for another reason than a link or listening
  programs (set to the home, a system folder, a protected place or inside
  SAM's own folders), as the launch log does, except with the whole home
  shared. It also
  says that Landlock's rules for the user folders, the extra writable
  folders and the files opened with the app, and a terminal app's start
  line, take the start's plan; only Landlock's rules for the home itself
  and for the extra sockets still follow the settings on their own.
