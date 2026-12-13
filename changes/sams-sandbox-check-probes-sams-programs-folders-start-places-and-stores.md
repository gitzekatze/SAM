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
  writing, since the app could change the mode (not SAM's programs). A
  program that runs, which the kernel refuses to open for writing, is
  judged by whether its mount is read-only.
- A file the check expects writable that only Landlock refuses, and a
  folder the same on a file system without invisible files, pass the
  check: the kernel's yes counts there. So does a folder or file you own
  whose mode refuses writing, which counts as writable without a try.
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
- A read-only drive at the top of the home, or a file of another user,
  under a grant that allows writing still fails the check, though the
  sandbox does what it should.
- The check's list of system places is now tested with each setting it
  reads granted alone, so a list that names a setting's places under the
  wrong setting fails the test.
