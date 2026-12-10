### SAM remembers where an extra folder leads and asks when that changes

- When you add an extra folder, read-only or writable, SAM now remembers
  where it really leads (for example `~/Music`, a link to `/data/music`).
  If another program later points the link somewhere else, or makes the
  folder a link, SAM does not start the app: it shows neither place and
  makes nothing in them. Before, the app saw whatever the link pointed
  to at that start.
- The message names the folder, where it led and where it leads now. The
  app's page and `sam-jail info` list each such folder with both places
  and how risky the new place is. If you changed the link yourself,
  confirm the new place on the app's page (*Confirm New Places*) or with
  `sam-jail review`; otherwise put the link back and start the app as
  usual. Starting again does not help, so there is no *Start anyway*.
  While such a folder waits, the page offers no one-click *Mark as
  Reviewed* or *Got It*, which would confirm its new place unasked.
- An extra folder added before this change is compared with where it is
  written, so a folder that leads elsewhere asks once. So does each
  extra folder in your home when the home itself is later moved behind a
  link (for example from `/home` to `/var/home`).
- A folder whose place is not there at a start (a drive not plugged in)
  is not shown and not compared; the first start that finds it compares
  it.
- An extra folder you add is now stored cleaned: without `/.`, doubled or
  trailing `/`, with each `..` taken back the way Linux reads it, and
  written from `~` in your home. Folders already in the settings keep
  their text. A folder written without a leading `/` or `~` stays
  refused.
- Links that a tool points elsewhere at every update (SDKMAN's `current`,
  Nix profiles, `/etc/alternatives`) ask again after each such update:
  grant the folder they lead to instead.
- Not covered: user folders (Documents, Music …), the links at the top of
  your home that *Your files* follows and files opened with the app are
  not remembered.
