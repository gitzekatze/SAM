### SAM's helper checks every other place SAM binds from the home before the app runs

- Besides the extra writable folders and the files you open, SAM's helper
  now checks inside the finished sandbox, before the app runs, every place
  SAM binds from your files: the home, the app's own home kept between
  starts, the user folders, the extra read-only folders, the fonts and
  theme files, the folders SAM pins and the places it locks (start files,
  menu entries, SAM's own programs), SAM's own binds and the extra sockets.
  A second program that swaps one of them, or a folder on its way, while
  the start is prepared ends the start before the app runs, as for the
  extra writable folders: a pin swapped for a link can no longer make a
  start place writable, a lock carried away can no longer leave a decoy in
  its place, and a read-only folder or a socket swapped for a key folder or
  another program's socket never reaches the app.
- A home kept behind a link (`/home/u` a link to `/data/u`, or Fedora
  Atomic's `/home` a link to `/var/home`) works as before: that link
  counts as the home's real place, and a link below it does not.
- Room service builds no room in a start where a source it opens for the
  rooms is not the very file or folder SAM judged at that place for the
  app, and says so when the app starts.
- Nearly every start now has places to check, so SAM's helper comes for
  nearly every start, also for apps with Landlock and the syscall filter
  off. Without the helper, such a start stops and offers "Start anyway,
  this time", as for a missing protection layer. The check needs Linux 5.8
  or newer; on an older kernel, nearly every start stops and says so.
- The home, a folder SAM pins or one of SAM's own binds that is not there
  when SAM binds it stops the start, naming it, where the sandbox failed to
  start before. A user folder, an extra read-only folder or an extra
  socket that is not there is no longer bound, and the start notes it.
- Another app that SAM runs with the same start file locked cannot save
  over that file or rename it away while the first app runs.
- Not covered: a place that a program outside every sandbox changes while
  the app runs (saving over a locked start file removes its lock until the
  next start); the empty folders and masks SAM puts over places, the
  system's places and the display, sound and bus sockets, which SAM binds
  by their path as before; an extra socket or a bind of SAM's own at a
  place SAM cannot tell the sandbox reaches without a link, which stays
  unchecked; a swap on a filesystem whose inode numbers come from the path
  (mergerfs) or repeat across a server's filesystems (a CIFS share
  spanning several); and a flaw in Bubblewrap itself.
