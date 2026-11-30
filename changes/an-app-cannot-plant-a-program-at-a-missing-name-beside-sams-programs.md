### An app cannot put a program under a name of SAM's programs that is missing

- SAM runs its programs from the folder that holds its own program: the
  command line `sam-jail`, the launcher `sam-jail-run`, the window
  `sam-jail-gui` and SAM's own D-Bus filter `sam-xdg-dbus-proxy`. SAM kept
  those that exist read-only, but where one was missing (the window when
  only the command line is installed, the D-Bus filter after
  `cargo install`, or any program a developer build has not built yet),
  an app that may write that folder, such as `~/.cargo/bin` with the whole
  home writable, could put a program of its own there, and SAM would have
  run it outside the sandbox.
- Before a start that shows that folder writable, also one that shows only
  that folder writable, SAM now makes each missing name an empty file that
  cannot run, and keeps it read-only for the app like its programs. A
  folder or anything else at such a name that is not a link is kept
  read-only too, so the app cannot remove it to make room for a program.
- Wherever SAM takes one of these programs from beside its own (menu
  entries, the window, SAM's helper, the sandbox SAM unpacks AppImages in,
  a menu start's notice and SAM's D-Bus filter), it takes only a program
  that can run and never a link at that name. The empty file counts as
  missing: a start never fails at running it, menu entries take a
  system-wide launcher instead where there is one, and the notice never
  offers a button that runs nothing. A menu entry whose launcher exists but
  cannot run is now reported. Where SAM finds no launcher at all and a
  link lies at the launcher's name beside its program, SAM writes no menu
  entry that would run the link, and says why.
- SAM makes nothing where a start does not show that folder writable (a
  system-wide install), and nothing through a link. Nor where neither SAM
  nor the app can write the folder (a read-only filesystem, or a folder of
  another user, such as `/usr/bin` with `/usr` granted): the app cannot
  put a program there, and the start goes on as before. Where the app
  could write the folder and a link lies at one of these names, SAM does
  not start the app: it cannot lock a link, so the app could replace it
  with a program of its own. SAM leaves the link as it is and says which
  link it is and what to do: remove it, or take back the app's write
  access to that folder. A missing name SAM cannot make there (no space
  left, or a folder of yours that you made read-only, which the app could
  make writable again) stops the start the same way, naming the place. The
  app keeps the record of its last start, and nothing is offered to
  repair, also when *Check the sandbox before each start* runs its check
  first.
- The empty files are read-only for everyone, whatever your umask.
- SAM cannot tell a program an app put at one of these names before this
  version from its own. If you keep SAM's programs in a folder an app could
  write, delete each of these names there that you did not install, and
  install SAM again.
- Installing the real program later with `make install` or `install`
  replaces the empty file. `cargo install` refuses to overwrite a file it
  did not install: run it again with `--force`.
- Removing SAM leaves these empty files, as it leaves the empty files and
  folders SAM made in your home.
