### Bubblewrap never walks a link the app planted in a folder it can write

- Bubblewrap before 0.12.0 follows a link it meets on the way to a place
  it makes while it sets up a sandbox, and so makes folders or files
  outside the sandbox, where the link leads. An app could leave such a
  link in its private home, or in the layer that takes the changes to its
  writable app folder, for its next start or for a room Room service
  builds for it while it runs.
- Before Bubblewrap runs, SAM now looks at every place Bubblewrap makes in
  those two folders, one part at a time, without following any link. In a
  writable app folder it looks at what the sandbox shows there, the
  app's changes over the app as SAM unpacked it, so a link in either
  stops the start. A link stops the start, and SAM names it and says what
  you can do, never asking you to remove anything; SAM's own link from an
  earlier start passes. The start, the sandbox check and `sam-jail
  command` stop alike, and a stopped start keeps the record of the last
  start that ran.
- With a writable app folder, SAM binds a system library that the AppImage
  names through a link of its own at the file's real place in the app as
  SAM unpacked it, so the app still starts and no link lies on the way.
- Room service looks the same way at every place a room's Bubblewrap makes
  below the app's private home, and refuses the room at a link.
- SAM puts a system library in place of a bundled one only where the
  unpacked app holds that file itself, never through a link that leads
  out of the app or nowhere. Where that leaves a bundled library you asked
  for replaced nowhere, the start's notes name it and say why.
- SAM's window now shows the whole text of each stop, over as many lines
  as it needs, as the menu's notification and the command line do, and
  also the whole note it shows when it did not start an app for a missing
  protection. The stop by SAM's helper at a link the app left
  in its home no longer asks you to remove it, and says what to look at.
- The raw Bubblewrap argument `--args`, which reads more arguments from a
  descriptor SAM cannot see, now stops the start.
- Not covered: a second running copy of the app, or another program that
  can write these folders, can still plant a link in the moment between
  SAM's look and Bubblewrap's setup; Bubblewrap 0.12.0 closes that. Places
  below a folder of your computer shown in the sandbox (a user folder, the
  fonts, a folder the app may write) are not looked at, nor places your
  own raw Bubblewrap arguments make in the read-only app folder, nor other
  flaws of Bubblewrap.
