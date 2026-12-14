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
  start. A link there, or a folder SAM cannot look into, now stops the
  start with a text of its own that names the place and that folder of
  your computer and does not say who made the link: you, another app or
  another program may have. Places below a folder shown read-only that
  lies in such a folder are looked at too. Room service gets the same
  folders and refuses a room at a link there too.
- A start of an app whose plan differs from that of a copy of the same app
  that is running or being started (a setting changed since: a place
  hidden, a folder granted) now stops before Bubblewrap runs, at once and
  without waiting. It names that copy by the process of SAM that started it
  and asks you to close that copy first (code `other-copy-running`); nothing is recorded as a
  failed start. The plan is what SAM's pins depend on: the folders the app
  can write in which Bubblewrap makes places, and those places. A file
  opened with a running app is not part of it, so opening another file
  keeps working. A copy counts only while the SAM process that started it
  holds its start, so a folder that a killed SAM left behind never blocks a
  start.
- SAM's window now answers such a start, and a start refused while the
  app's sandbox is being changed, with what happened and without a repair
  offer, instead of "The app stopped with an error (code 1)" with *Fix It*:
  the app never ran. SAM's menu launcher ends with codes of their own for
  them (77 and 78).
- SAM's window says "The app stopped with an error" only when SAM's record
  shows that the app ran in this start. Every other start that ends with an
  error, and that no answer of its own covers, is one SAM refused before
  the app ran: a preparation that failed (such as the stop in a folder
  shown read-only, below), a sandbox Bubblewrap could not build, or a start
  of which SAM's record holds nothing. The window now says that SAM did
  not start the app, with SAM's own reason from its record. It offers
  *Fix It* when the record holds that failed start, whose page offers
  repair steps and settings, and *Details* otherwise. When SAM's record
  cannot be read, the window says only the code the start ended with. No
  exit code changes.
- A start whose sandbox shows a folder of your computer read-only where
  Bubblewrap would have to make a place (the X11 socket in a `/tmp` that an
  older setting shows read-only) now stops before Bubblewrap runs, naming
  the place and the folder, instead of failing inside Bubblewrap. In `/tmp`
  or the runtime folder shown read-only, a link at such a socket's place or
  on the way to it, a link to nothing included, stops the start the same
  way, naming the link: another program may have left it there, and
  Bubblewrap before 0.12.0 would make the socket's empty file where it
  leads.
- The doctor warns about a Bubblewrap that follows such a link, found by
  trying it in a scratch folder of SAM's (*Links in writable folders*);
  where the same test sandbox fails even without a link, it says it could
  not test it, never that Bubblewrap is safe. Only Bubblewrap 0.12.0 or
  newer keeps another app or program that can write a folder another
  app's sandbox shows from planting a link in the moment between SAM's
  look and Bubblewrap's setup.
