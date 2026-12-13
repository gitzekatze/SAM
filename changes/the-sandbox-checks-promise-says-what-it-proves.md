### SAM's list of functions says what the sandbox check proves

- The short promise of the sandbox check in the list of SAM's functions
  now says what the check proves: that the sandbox shows the home, the
  user folders and the extra folders as the start decided, within the
  settings and SAM's own rules, and that the network, display, sound,
  device, D-Bus, socket, environment and protection-layer settings apply.
  An independent model double-checks the start's decisions against the
  settings in SAM's test suite, on fixed sample homes, not on your
  computer, so unusual homes on users' computers are not double-checked.
  Before, the promise said that the check confirms that every setting
  applies, which says more than the check proves since it takes its
  expectations for your folders from the start's plan. The README and the
  guide say the same about *Test* and `sam-jail verify`.
- The threat model now says that the app page also names a granted user
  folder the start refuses for another reason than a link or listening
  programs (set to the home, a system folder, a protected place or inside
  SAM's own folders), as the launch log does, except with the whole home
  shared, and it names the app page's tests as the proof. It also says
  that Landlock's rules for the user folders, the extra writable folders
  and the files opened with the app, and a terminal app's start line,
  take the start's plan; only Landlock's rules for the home itself and
  for the extra sockets still follow the settings on their own.
