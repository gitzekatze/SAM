### Landlock never lets an app write where the sandbox shows nothing writable

- Landlock, the second barrier around your files, now takes the extra
  folders you allow the app to write from the start's plan, as the
  sandbox's mounts do. An extra folder the start leaves out or shows
  read-only gets no write rule: one reached through a link the app could
  have made, one that leads somewhere else than where it led when you
  granted it, one inside SAM's own folders, one below a folder the start
  leaves out, and one that is a start place (for example
  `~/.config/autostart`, or `~/bin` with *Your files*). Before, Landlock
  took the extra folders from the settings and let the app write in each
  of them at the path as written, also where the sandbox showed nothing
  writable, and through a link the app had made, in a folder shown
  read-only: a mount that showed such a place writable by mistake was then
  stopped by nothing.
- An extra folder reached through a link (for example `~/work` leading to
  `/data/work`) now gets its write rule where the sandbox shows it. Before,
  Landlock put the rule only at the link; where the sandbox did not show
  that link (in a private home), the app could not write in the folder
  although the sandbox showed it writable.
- A folder below another one you allow the app to write stays writable
  through that folder, as before. A program the app starts in a sandbox
  of its own through Room service (such as GTK's image loader) gets the
  same rules as the app.
