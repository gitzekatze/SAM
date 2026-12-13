### SAM's sandbox check probes SAM's programs and folders, every start place and store, and each entry of your files

- The sandbox check now also looks, by a walk of its own through the
  places the settings and the computer name, at SAM's programs (none may
  be writable, SAM's helper inside the sandbox among them), at SAM's own
  folders at the top and one level inside, at every start place (at most
  read-only) and at every key folder and credential store the settings
  do not give (hidden). It looks at them under the home as named and as
  it really is, under the folders `XDG_CONFIG_HOME` and `XDG_DATA_HOME`
  name, also outside the home, and where each really leads. With *Your
  files* in a private home, it probes each entry at the top of the home
  at the access the start shows it, a hidden one absent. A user folder or
  extra folder at a store or inside a start place is expected no more
  than that place. What a link inside a start place leads to is not
  looked at.
- Before, it probed start places only at `~/.config/autostart` and
  `~/.local/share/applications` with the whole home, and none of SAM's
  programs, folders or the entries of *Your files*.
- Whether the app can write a folder or file, the probe first asks the
  kernel without writing. That answer does not ask Landlock, so a folder
  the kernel lets the app write still gets an invisible file, which
  Landlock refuses where it does not let the app write; a file is opened
  for writing (making, shortening and changing nothing) only where the
  kernel's answer does not settle it. A sandbox that does what it should
  has none of your files opened for writing. A folder or file you own on
  a writable mount counts as writable even where its mode refuses
  writing, since the app could change the mode, one of SAM's programs
  included. A program that runs, which the kernel refuses to open for
  writing, is judged by whether its mount is read-only.
- The probes that nothing can be made in `/usr`, `/etc` and, with the
  whole home, in `~/.config/autostart` and `~/.local/share/applications`
  now judge writing by the same measure as every other probe. Before,
  they only tried an invisible file, so an autostart folder you own
  whose mode refuses writing passed even where the app could change its
  mode. Where two probes would look at one place, the check leaves one
  out only where the other looks for the same object, or for whatever is
  there, and lets through no more.
- A file the check expects writable that only Landlock refuses, and a
  folder the same on a file system without invisible files, pass the
  check: the kernel's yes counts there. So does a folder or file you own
  whose mode refuses writing, which counts as writable without a try;
  for one of SAM's programs that Landlock refuses too, the check fails.
- Each app is checked again once, because the check looks at more
  places; it is checked again when a start place, store or entry of
  *Your files* appears or goes away, when SAM's AppImage or SAM's folders
  move or another file takes the AppImage's place, not when the same
  file is saved anew or the same AppImage starts again.
- Where today's sandbox shows more than SAM's rules allow, the check now
  fails: a start place or store in a settings or data folder outside the
  home that a user folder or extra folder shows, a user folder or extra
  folder at such a store or inside such a start place, and a start place
  at the top of the home where `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is the
  home itself, with the whole home writable. With *Check before each
  start*, such an app does not start until SAM's guard covers these
  places: for the places outside the home with step 9 of SAM's plan, for
  the top of the home only after the beta.
- The check never expects more than you may do at a place yourself
  outside the sandbox, judged before the start: a read-only drive, or a
  folder or file of another user, under a grant that allows writing is
  expected at most read-only, so a sandbox that does what it should
  passes. Before, the check failed there, and with *Check before each
  start* such an app did not start. This only lowers what the check
  expects; where the app can write such a place after all, it still
  fails. An app is checked again when whether you may write a place it
  is granted writable changes. A place you can neither read nor write
  yourself still fails the check under a grant.
- The check's list of system places is now tested with each setting it
  reads granted alone, so a list that names a setting's places under the
  wrong setting fails the test.
