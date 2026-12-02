### SAM's helper checks every other place SAM binds from the home before the app runs

- Besides the extra writable folders and the files you open, SAM's helper
  now checks inside the finished sandbox, before the app runs, every place
  SAM binds from your files: the AppImage file itself, the home, the app's
  own home kept between starts, the user folders, the extra read-only
  folders, the fonts and theme files, the folders SAM pins and the places
  it locks (start files, menu entries, SAM's own programs), SAM's own binds
  and the extra sockets. A second program that swaps one of them, or a
  folder on its way, after SAM's look and before the sandbox is built ends
  the start before the app runs, as for the extra writable folders: a pin
  swapped for a link can no longer make a start place writable, a lock
  carried away can no longer leave a decoy in its place, and an AppImage
  file, a read-only folder or a socket swapped for a key file, a key folder
  or another program's socket never reaches the app.
- A home kept behind a link (`/home/u` a link to `/data/u`, or Fedora
  Atomic's `/home` a link to `/var/home`) works as before: that link
  counts as the home's real place, and a link below it does not, except on
  the way to SAM's own folders (the app's own home kept between starts,
  SAM's own binds), which SAM takes with their links as before.
- The app sees its AppImage file at `$APPIMAGE` only when the file at the
  AppImage's place is the AppImage SAM unpacked, by the fingerprint SAM
  recorded when it unpacked it. The links on its way are followed as
  before, so an AppImage whose folder was moved to another disk, with a
  link left in its place, keeps its `$APPIMAGE`. A link there to a key, or
  any other file, whoever put it there, is no longer shown: `$APPIMAGE` is
  not set, the app starts from SAM's unpacked copy, and the start says that
  *Unpack Again* takes a new file.
- Room service builds no room in a start where a source it opens for the
  rooms is not the very file or folder SAM judged at that place for the
  app, and says so when the app starts.
- Nearly every start now has places to check, so SAM's helper comes for
  nearly every start, also for apps with Landlock and the syscall filter
  off, and also when only the start's own preparation makes the place (an
  extra writable `~/.config` that is not there yet). Without the helper,
  such a start stops and offers "Start anyway, this time", as for a missing
  protection layer. The place check holds none of the places it opened,
  the AppImage file among them, while the app runs, with its helper or in
  a start begun that way; Room service keeps its own handles only of
  places on the file system of the root or of the home, so a removable
  drive can be unmounted. The
  check needs Linux 5.8 or newer; on an older kernel, nearly every start
  stops and says so.
- The home, a folder SAM pins or one of SAM's own binds that is not there
  when SAM binds it stops the start, naming it, where the sandbox failed to
  start before. A user folder, an extra read-only folder or an extra
  socket that is not there is no longer bound, and the start notes it.
- Another app that SAM runs with the same start file locked cannot save
  over that file or rename it away while the first app runs, as before; a
  test now shows it.
- Not covered, bound by their path as before: the empty folders SAM makes
  for its own places (the empty folders and the `/dev/null` it puts over
  places it hides are checked too in the app's own sandbox, see the change
  on covers); the system's
  places and the system's font cache;
  the device nodes an app is given; the unpacked app and the system
  libraries that replace bundled ones; SAM's own runtime files (the
  account files, the `hosts` file, the X11 login cookie, its tool
  stand-ins, its helper and the helper's settings); the sockets SAM passes
  in from its runtime folder or the computer (display, sound, the session
  and system bus, the SSH agent, printing, Room service's own socket); the
  places your own raw Bubblewrap arguments bind; the app's own home kept
  between starts when it is not there as SAM binds it; and the AppImage
  file, an extra socket or a bind of SAM's own at a place SAM cannot tell
  the sandbox reaches without a link.
- Also not covered: the AppImage file changed in place by a program that
  keeps its inode, size and modification time (SAM reads its checksum only
  where these differ); a place that a program outside every sandbox
  changes while the app runs (saving over a locked start file removes its
  lock until the next start); a swap on a filesystem whose inode numbers
  come from the path (mergerfs) or repeat across a server's filesystems (a
  CIFS share spanning several); and a flaw in Bubblewrap itself. A copy
  with the AppImage's own content at its place is shown, which is
  harmless.
