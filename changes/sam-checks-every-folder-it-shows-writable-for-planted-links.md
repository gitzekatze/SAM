### SAM checks every folder it shows writable for planted links

- Before Bubblewrap runs, SAM now looks for planted links not only in the
  app's private home and its writable app folder, but in every folder of
  your computer the sandbox shows writable: the whole home, an extra
  folder, a user folder or a folder opened with the app, the runtime
  folder, `/tmp` that an older setting shows, and the computer's side of
  SAM's own writable binds. SAM places the display's, sound's and bus's
  sockets at fixed names in the runtime folder and `/tmp`, so an app with
  such a folder could leave a link there that made Bubblewrap before
  0.12.0 create empty folders or files outside its sandbox at its next
  start. A link there now stops the start with the same text as a link in
  the private home. Room service gets the same folders and refuses a room
  at a link there too.
- A start of an app whose plan differs from that of a running copy of the
  same app (a setting changed since: a place hidden, a folder granted) now
  stops before Bubblewrap runs, at once and without waiting. It names the
  running copy by the process of SAM that started it and asks you to close
  that copy first (code `other-copy-running`); nothing is recorded as a
  failed start. The plan is what SAM's pins depend on: the folders the app
  can write in which Bubblewrap makes places, and those places. A file
  opened with a running app is not part of it, so opening another file
  keeps working.
- A start whose sandbox shows a folder of your computer read-only where
  Bubblewrap would have to make a place (the X11 socket in a `/tmp` that an
  older setting shows read-only) now stops before Bubblewrap runs, naming
  the place and the folder, instead of failing inside Bubblewrap.
- The doctor warns about a Bubblewrap that follows such a link, found by
  trying it once in a scratch folder of SAM's (*Links in writable
  folders*). Only Bubblewrap 0.12.0 or newer keeps another app that can
  write the same folder from planting a link in the moment between SAM's
  look and Bubblewrap's setup.
