### SAM can show an app your files without your hidden settings and passwords

A new setting, *Your files* (`filesystem.files`, read-only or read and
write), shows an app the folders and files you see in your home folder,
except those that hold passwords, keys or other programs' settings, and
through this setting none of the hidden files and folders at the top of
your home:

- Each visible folder and file at the top of your home is shown by
  itself; without the whole home, the top is as it was when the app
  started, and inside each entry everything is live, hidden files
  included. The user folders are shown too, wherever they are, by the
  same rules as an entry, unless you set one on its own: then its own
  setting wins.
- *Your files* never mounts a hidden entry, so a password file that
  another program replaces or makes while the app runs stays out, also in
  a namespace the app makes itself. SAM's own read-only font and theme
  binds and extra folders you grant still show theirs.
- An entry or user folder that holds a password store, a key folder,
  another program's settings folder (as `XDG_CONFIG_HOME` and the other
  folder variables name it) or SAM's own folders is not shown, and one
  that holds a start place, or a hidden setting kept there through a link
  at the top (`~/dotfiles` where `~/.vim` is a link into it), is shown
  read-only unless another grant shows it writable, each named in the
  launch log; a link on the way to such a
  place counts as the place. Where a settings folder is your home itself
  or a folder above it, no entry at the top is shown, only the user
  folders. The full rules are in the security documentation, *Your
  files*.
- A link at the top is made anew as a link. Where it leads outside your
  home, its target never gets more access than a user folder or extra
  folder you set read-only there.
- What the app saves directly at the top of your home lands in its own
  home folder (*Files This App Saved*), and SAM names it after the run.
  Without the whole home, the app cannot rename or remove an entry at the
  top.
- SAM rates *Your files* Think twice at either access, also with the
  network, and asks first. The window shows it as a new row in the Files
  group.

Also:

- A read-only extra folder that only reads a start place (`~/.gitconfig`,
  `~/.config/fish`) is now rated Think twice instead of Dangerous, as the
  whole home read-only is. Writing a start place, and reading a password
  store, key folder or SAM's own folders, also where a link or a folder
  variable puts them, stays Dangerous.
- Landlock no longer allows writing in a user folder that SAM does not
  show (one set to a system folder, to a folder where programs outside
  the sandbox listen, or reached through a link the app could change),
  for every app; such a folder was never mounted, so only the Landlock
  rule goes.
- A terminal app's start line names only the user folders the start
  mounts; one that does not exist is no longer named.
- A link with another target where SAM makes a link for a user folder
  kept as a link in an app's own home (SAM's own from an earlier start
  whose target you changed since, or one the app made) no longer stops
  every start, for every app: SAM removes it without following it and
  replaces it when no other start of the app runs, and a start note names
  it and where it pointed. Beside another start it still stops the start,
  and a link where Bubblewrap mounts or makes a folder still stops it as
  before.

Not covered: with read and write, the app can still leave files in your
folders that programs outside run later (project folders, launchers,
program folders SAM does not know), and it reads the secrets and other
programs' data you keep in visible folders, and a setting kept there.
A setting linked from inside a hidden folder (`~/.config/kitty` a link
to `~/dotfiles/kitty`) leaves its folder at the access you chose, unless
it is a start place SAM knows. A hard link of a password file
inside a visible folder looks like any other file there. A link the app
made at the top or inside an entry in an earlier start with more write
access is judged by the access of the start at hand. Leftovers of a
start whose launcher was killed, or that ran beside another start of the
app, stay in the app's own home. The app page may name a little less as
kept read-only than the start does where a font or theme link leads into
an entry or a hidden link at the top leads into a user folder, and the
sandbox check does not probe each entry yet.
