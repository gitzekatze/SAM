### With the whole home read-only, the app gets a home of its own

- With the whole home shown read-only, the app now gets a writable home of
  its own at `/run/sam/home`, where `HOME` and the app's passwd entry lead.
  It is the folder SAM keeps for the app without the whole home, so an app
  moved between the two keeps its settings; without a home kept between
  starts it is an empty folder of the sandbox's own, made new at each
  start. Before, `HOME` named the read-only home, and the app could save
  its settings nowhere.
- An app whose settings already show the whole home read-only now reads
  and saves its settings in its own home. Settings it read from your home
  before are not there, so it starts with fresh settings, or with the ones
  it saved in its own home without the whole home.
- The person's home stays read-only at its place, with keys, password
  stores and SAM's own folders hidden as before. Writable user folders and
  extra folders keep their access at their real places.
- SAM writes its own copy of `user-dirs.dirs` into that home, read-only,
  naming all eight user folders by absolute paths at their real places, so
  file dialogs still offer Documents, Downloads and the others. SAM binds
  no font folder, font setting or theme file of the person's into that
  home.
- The app starts in its own home when it cannot see the folder it was
  started from.
- A terminal program's start line names that home by its place, beside
  the read-only home: "its own home folder at /run/sam/home (read and
  write)".
- Landlock lets the app write its own home and, in the read-only home,
  only the places granted writable.
- The sandbox check probes the app's own home: writable, the folder SAM
  keeps for the app where SAM keeps one, never your home itself, and
  named by `HOME`. A sandbox that leaves it read-only, or that shows your
  home there, fails the check; where SAM keeps the app's home between
  starts, so does one that shows any other folder there.
- SAM reads your `user-dirs.dirs` as a plain file only, at most 64 KiB (a
  larger file counts as empty), and only from the folder an absolute
  `XDG_CONFIG_HOME` names, else from `~/.config`, for the user folders it
  grants and for its copy alike.
- A link the app left at a place SAM makes in that home stops the start
  before the app runs, naming the link.
- Apart from how SAM reads `user-dirs.dirs`, the whole home shown
  writable and every start without the whole home are unchanged.
