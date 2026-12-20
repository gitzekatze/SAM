### A killed `sam-jail` takes its unpacking with it

- When `sam-jail`, the program that does SAM's work for the window and the
  command line, is ended hard while it unpacks an AppImage (a crash, the
  computer's out-of-memory killer, `kill -9`), the unpacking now ends
  with it from the first program `sam-jail` starts for it. Before, the
  unpacking ended with `sam-jail` only once Bubblewrap had started: a
  `sam-jail` killed earlier, while `systemd-run` set up the unpacking's
  memory scope, left the unpacking to run on to its end inside its
  sandbox.
- The kernel now ends the first program of every unpacking when
  `sam-jail` ends: `systemd-run` where the memory scope holds, otherwise
  Bubblewrap. Bubblewrap's own `--die-with-parent` then ends everything
  inside the sandbox. SAM's check of the memory scope, its preview of an
  app's name and icon, and its signature check with GnuPG, where GnuPG
  runs in its sandbox, start the same way.
- Where the kernel starts Bubblewrap as a secure exec (installed setuid
  or setgid, with file capabilities, or moved into a security module's
  own domain), it drops that signal. There, a `sam-jail` killed in the
  short span before Bubblewrap sets its own `--die-with-parent` still
  leaves the unpacking running, and nothing else ends it.
