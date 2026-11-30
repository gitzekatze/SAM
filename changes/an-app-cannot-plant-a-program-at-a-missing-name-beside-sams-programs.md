### An app cannot put a program under a name of SAM's programs that is missing

- SAM runs some of its programs from the folder that holds its own
  program: menu entries run `sam-jail-run`, a menu start's notice runs the
  window `sam-jail-gui`, and a start with filtered D-Bus runs SAM's own
  D-Bus filter `sam-xdg-dbus-proxy`. SAM kept those that exist read-only,
  but where one was missing (the window when only the command line is
  installed, or the D-Bus filter in a developer build that has not built
  it), an app that may
  write that folder, such as `~/.cargo/bin` with the whole home writable,
  could put a program of its own there, and SAM would have run it outside
  the sandbox.
- Before a start that shows that folder writable, SAM now makes each
  missing name an empty file that cannot run, and keeps it read-only for
  the app like its programs. SAM's lookup of its D-Bus filter and a menu
  start's notice take such a file for missing, so the notice never offers
  a button that runs nothing.
- SAM makes nothing where it cannot write itself (a system-wide install
  or its AppImage), nothing through a link, and leaves a link or a folder
  at such a name as it is. A link there is still not guarded: an app that
  may write the folder can replace it.
- Installing the real program later with `make install` or `install`
  replaces the empty file. `cargo install` refuses to overwrite a file it
  did not install and asks for `--force` for it.
- Removing SAM leaves these empty files, as it leaves the empty files and
  folders SAM made in your home.
