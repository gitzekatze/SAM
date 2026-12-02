### SAM decides once per start what an app sees, and opening an app's page no longer changes your home

- SAM now decides once per start what the start shows of your files (the
  home, the user folders, the extra folders, the files you open with the
  app, SAM's own binds), in one plan, before it prepares the start. The
  count of the places its helper checks, the preparation of your home, the
  watch of your start places and the sandbox's command read that plan and
  decide nothing again. Before, each of them decided anew, up to nine
  times per start.
- Where SAM's helper checks the start, SAM opens each place it grants
  right after any wait for the records of the apps already running, before
  it prepares the start, keeps it open until the sandbox's command is
  built, and its helper checks that the sandbox shows that very place. A
  second program that swaps a granted folder after SAM opened it, while SAM
  prepares the start, now ends the start before the app runs, also when it
  puts another real folder of the same name there; before, SAM looked
  again when it bound the folder and took the new one. A granted folder
  moved away after SAM opened it now ends the start too, and so does one
  removed and made again at its name. SAM names the place and offers only
  to try again. The same folder still at its name is bound and checked
  as any other, read-only where you granted it read-only, also on a file
  system that counts no links for a live folder; before, such a file
  system left it out, so a read-only folder inside a writable home was
  writable there. A locked start file, or a granted place SAM opens only
  when it binds it, that another program saves over right after SAM
  opened it now ends the start too; before, it was left out, and it
  stayed writable through a writable home. So does the AppImage file
  replaced right after SAM checked it, as the security page already said;
  before, the app started without it.
- When SAM's look at the start puts back a link an app had changed, or
  moves aside what an app planted, after SAM decided what the start shows,
  the start ends as a place that changed, whatever lies behind it, since
  SAM may have decided through what that look undid. It ends once for each
  such change: trying again works, and the next start decides on the home
  as it is then.
- A granted folder that is not there when SAM opens the places (an extra
  writable `~/.config` on a fresh home, which SAM makes) is looked at when
  SAM binds it, as before. One deleted after SAM decided, with nothing at
  its name, is not shown, and the start's notes say it was not there.
- Opening an app's page, which shows the command a start would run, and
  `sam-jail command` no longer change anything in your home outside SAM's
  own folders: no empty start files or empty files at the names of SAM's
  programs are made, no record of your home is kept, and nothing another
  app left in a start place is moved aside. The command shown is the one
  for your home as it is now; a start may first make the missing start
  places and lock them too. Both still stop at a link at a name of SAM's
  programs and at a link the app planted where the sandbox makes a place.
- The arguments SAM gives Bubblewrap are the same as before, except on a
  file system that counts no links for a live folder, where SAM now binds
  the folders it left out there before.
- When the folder holding a place SAM hides is gone by the time SAM takes
  it, the start's message now says that SAM chose to hide a place in that
  folder and that something changed it while the start was prepared.
- Not covered: a start begun without SAM's helper (*Start anyway, this
  time*), where SAM looks at each place when it binds it, as before, and
  nothing checks what it chose; a granted folder swapped for another real
  folder, moved away, or removed and made again between SAM's decision and
  the moment SAM opens it (a time that includes any wait for the records
  of the apps already running), which is taken as it is then, as before;
  an app that keeps changing a watched place (one with the whole home
  writable that plants again and again where a new launch looks), which
  makes each start of that home stop once more, keeping apps from starting
  but never making a start less safe; a leftover of a launch whose launcher
  is gone in another home SAM keeps a record of, which SAM's look at the
  start settles too, so it stops this start once;
  Landlock's rules and a terminal app's start
  line, which still work out the files opened with the app and the extra
  folders from the settings on their own, as before; the pins, locks and
  covers, which SAM still works out when it builds the command, after it
  prepared your home.
