### SAM gives an extra folder no Landlock write rule of its own where the sandbox does not show it writable

- Landlock, the second barrier around your files, now takes the extra
  folders you allow the app to write from the start's plan, as the
  sandbox's mounts do. An extra folder the start leaves out or shows
  read-only gets no write rule of its own: one reached through a link the
  app could have made, one inside SAM's own folders, one below a folder
  the start leaves out, and one that is a start place. Before, Landlock
  took the extra folders from the settings and gave each a write rule at
  the path as written, which it follows to where a link leads. So a link
  the app had made at the name of an extra folder you allow it to write
  (for example it replaced `/data/work/notes` with a link to
  `/data/reference`, a folder you allow it to read only) gave the folder
  the link leads to a write rule: a mount that showed that folder writable
  by mistake was then stopped by nothing.
- The home's own rule is unchanged. Where the app's home is private, or
  the whole home is granted read and write, Landlock still allows writing
  in all of it, also where the sandbox shows a place inside it read-only
  (a start place such as `~/.config/autostart`, or the whole home when
  `~/.config/sam` leads to it). There, as before, the place's read-only
  mount guards it.
- An extra folder reached through a link (for example `~/work` leading to
  `/data/work`) now gets its write rule where the sandbox shows it. Before,
  Landlock put the rule only at the link; where the sandbox did not show
  that link (in a private home), the app could not write in the folder
  although the sandbox showed it writable. A program the app starts in a
  sandbox of its own through Room service (such as GTK's image loader)
  can now write there too, as the app can.
- A folder below another one you allow the app to write stays writable
  through that folder, as before.
