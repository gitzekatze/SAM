### SAM keeps your password files hidden from an app that reads your whole home, also when they change while it runs

With the whole home shown read-only, SAM no longer shows your home as one
mount with covers over the password files. Before, a cover sat on the old
file: when a program outside the sandbox saved a password file by putting
a new file in its place (Git's credential store saves `~/.git-credentials`
this way), the app could read the new one until it ended.

- The top of your home is now a folder of the sandbox's own, with each
  file and folder there shown read-only by itself and each link made anew
  as a link. So is each small folder that holds a password file directly,
  such as `~/.cargo`, `~/.gem`, `~/.var`, `~/.config/git`, or the folder a
  password file kept as a link really lies in, also before that file is
  first made there. A file or folder whose name is not valid text is left
  out, and the start says so.
- A start with an extra folder or another grant of your whole home or a
  folder above it, or with anything mounted at the top of your home other
  than at a place SAM hides there (a second drive, a network folder, a
  `tmpfs`), or where SAM cannot read or understand the system's list of
  mounts, shows your home as one read-only folder with its covers, as
  before, and says why. Where SAM can read the system's list of mounts,
  it never opens such a mounted folder by itself, so one that does not
  answer cannot hold up the start; *Your files* leaves it out and says
  so. Where SAM cannot read or understand that list, *Your files* shows
  its entries as usual, each opened by itself, and says that SAM could
  not tell; a network folder there whose server no longer answers can
  then hold up the start.
- The keys and password files SAM hides there are simply not there, so
  one that another program replaces or makes while the app runs stays
  out, also in a namespace the app makes itself.
- Your user folders, extra folders, files you open with the app and *Your
  files* keep their access, writable where you set them writable.
- SAM's helper checks each of these places before the app runs, so one
  swapped while the start is prepared ends the start.
- The sandbox check now expects no folder of your computer at the home
  itself, only a folder the app can read and not write, and expects each
  small folder SAM rebuilds, a user folder among them, as the start shows
  it.

The price: the app sees the top of your home and these small folders as
they were when it started. A file you save there by replacing it looks
old to the app (an older Git user name, say), and a new file there
appears at its next start. Inside every other folder, everything stays
live. A start takes a little longer with many files and folders at the
top of your home.

Not covered: SAM keeps the covers, so a password file that another
program replaces or makes while the app runs can still be read until the
next start, in `~/.config`, `~/.local/share` and the folders
`XDG_CONFIG_HOME` and `XDG_DATA_HOME` name, in folders outside your home,
in a folder another setting shows on its own (a user folder, an extra
folder, *Your files*, a file you open with the app), in a small folder
with more than 200 files and folders or with a drive mounted in it, where
the folder a password file kept as a link would lie in is not there, and
in a start shown as one folder, as before. So can one in `~/.config/git`
where a program replaces that whole folder. The whole home writable is not
rebuilt and keeps its limits. With Room service on, a home with several
hundred files and folders at its top may leave Room service short of open
files.
