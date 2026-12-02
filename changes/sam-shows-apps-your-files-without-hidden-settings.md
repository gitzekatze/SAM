### SAM can show an app your files without your hidden settings and passwords

A new setting, *Your files* (`filesystem.files`, read-only or read and
write), shows an app every folder and file you see in your home folder,
and none of the hidden settings, keys and password files there:

- Each visible folder and file at the top of your home is shown by
  itself, as it was when the app started; inside each one everything is
  live, hidden files included. The user folders are shown too, wherever
  they are, unless you set one on its own: then its own setting wins.
- Hidden entries at the top are never mounted, so a password file that
  another program replaces or makes while the app runs stays out, also in
  a namespace the app makes itself.
- An entry that holds a password store, a key folder or SAM's own folders
  is not shown, and one that holds a start file or start folder is shown
  read-only, each named in the launch log. A link at the top is made anew
  as a link.
- What the app saves directly at the top of your home lands in its own
  home folder (*Files This App Saved*), and SAM names it after the run.
  The app cannot rename or remove an entry at the top.
- SAM rates *Your files* Think twice at either access, also with the
  network, and asks first. The window shows it as a new row in the Files
  group.

Also:

- A read-only extra folder that only reads a start place (`~/.gitconfig`,
  `~/.config/fish`) is now rated Think twice instead of Dangerous, as the
  whole home read-only is. Writing a start place, and reading a password
  store, key folder or SAM's own folders, stays Dangerous.
- A link SAM made for a user folder in an app's own home in an earlier
  start, whose target you changed since, no longer stops every start: SAM
  replaces it when no other start of the app runs.

Not covered: with read and write, the app can still leave files in your
folders that programs outside run later (project folders, launchers,
program folders SAM does not know), and it reads the secrets you keep in
your files. Leftovers of a start whose launcher was killed, or that ran
beside another start of the app, stay in the app's own home.
