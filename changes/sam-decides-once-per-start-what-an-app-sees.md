### SAM decides once per start what an app sees, and opening an app's page no longer changes your home

- SAM now decides once per start what the start shows of your files (the
  home, the user folders, the extra folders, the files you open with the
  app, SAM's own binds), in one plan, before it prepares the start. The
  count of the places its helper checks, the preparation of your home, the
  watch of your start places and the sandbox's command all read that plan
  and decide nothing again. Before, each of them decided anew, up to nine
  times per start.
- Where SAM's helper checks the start, SAM holds each place it grants from
  that decision on and binds that very place. A second program that swaps
  a granted folder after SAM decided, while SAM prepares the start, now
  ends the start before the app runs, also when it puts another real
  folder of the same name there; before, SAM looked again when it bound
  the folder and took the new one. SAM names the place and offers only to
  try again.
- A granted folder that is not there when SAM decides (an extra writable
  `~/.config` on a fresh home, which SAM makes) is looked at when SAM binds
  it, as before. One deleted after SAM decided is not shown, and the
  start's notes say it was not there.
- Opening an app's page, which shows the command a start would run, and
  `sam-jail command` no longer change anything in your home outside SAM's
  own folders: no empty start files or empty files at the names of SAM's
  programs are made, no record of your home is kept, and nothing another
  app left in a start place is moved aside. The command shown is the one for your home as it is now; a
  start may first make the missing start places and lock them too. Both
  still stop at a link at a name of SAM's programs and at a link the app
  planted where the sandbox makes a place.
- The arguments SAM gives Bubblewrap are the same as before.
- When the folder holding a place SAM hides is gone by the time SAM takes
  it, the start's message now says that SAM chose to hide a place in that
  folder and that something changed it while the start was prepared.
- Not covered: a start begun without SAM's helper (*Start anyway, this
  time*), where SAM looks at each place when it binds it, as before, and
  nothing checks what it chose; the pins, locks and covers, which SAM still
  works out when it builds the command, after it prepared your home.
