### The README names the places SAM writes outside its own folders, and each measured number its run

- The README said SAM writes nowhere outside its own folders. That was not
  true. It now lists the other places, checked against the code: the empty
  start places SAM creates in your home so it can show them read-only (and
  the empty files for missing names of its own programs); what an app
  leaves in the start places, the folders above them, `~/.ssh` and
  `~/.gnupg`, which SAM moves aside, renames or deletes; the links there
  that SAM makes again; the new AppImage and the kept old one of an update;
  other tools' menu entries that SAM hides, and the menu cache that
  `update-desktop-database` rewrites; its own icon and hidden menu entry
  when it runs without a system-wide installation; an app's own folder in
  `/tmp`; what you ask it for; short-lived files, including the folder for
  the sound-relay check; what the window's libraries and the programs SAM
  starts keep for themselves; and what the commands of developer builds
  write. The user guide's list of what stays after SAM is removed now also
  names the renamed items, the `/tmp` folders and the menu cache.
- The real-app and mutation-testing numbers in the README, on the trust
  page and on the development dashboard now name the day and the commit
  they were measured on, taken from the report itself: the commit it names
  as "`main` at <commit>". A report that names no commit this way, or two
  different ones, stops the number check. The reports page says that a
  report names an earlier run's commit another way. The dashboard also names the commit it was generated from.
- The release checklist and the testing page now ask for the full test set
  of 240 real AppImages before each release, not 120.
