### SAM names its tests of published sandbox escapes in its threat model

- The threat model names the tests that re-run published escapes from
  Bubblewrap, Flatpak and Firejail (typing into the shell that started an
  app, D-Bus signals and overhearing, and signals to an app's whole process
  group) where it describes typing into your terminal and the D-Bus filter. The promise about desktop services now
  also says that a signal an app sends to its whole process group never
  ends SAM itself.
- Where only unprivileged user namespaces are switched off and a setuid
  Bubblewrap is installed, the system check now names the sandboxes that
  need its sandbox test to pass: those in which SAM starts an app, unpacks
  an AppImage or relays sound.
- A test name and a contract line no longer say that a setuid Bubblewrap
  works or makes user namespaces available where that is not known: SAM
  tries it there, and the sandbox test shows whether it works.
