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
  at the access the start shows it, a hidden one absent.
- Before, it probed start places only at `~/.config/autostart` and
  `~/.local/share/applications` with the whole home, and none of SAM's
  programs, folders or the entries of *Your files*.
- The probe opens a file for writing without making, shortening or
  changing anything. A program that runs, which the kernel refuses to
  open for writing, it judges by whether its mount is read-only.
- Each app is checked again once, because the check looks at more
  places; it is checked again when a start place, store or entry of
  *Your files* appears or goes away, not when the same file is saved
  anew.
- Where today's sandbox shows more than SAM's rules allow, the check now
  fails: a start place or store in a settings or data folder outside the
  home that a user folder or extra folder shows, and a start place at the
  top of the home where `XDG_CONFIG_HOME` or `XDG_DATA_HOME` is the home
  itself, with the whole home writable. With *Check before each start*,
  such an app does not start until SAM's guard covers these places (step
  9 of SAM's plan; the top of the home in a later step).
- The check's list of system places is now tested with each setting it
  reads granted alone, so a list that names a setting's places under the
  wrong setting fails the test.
