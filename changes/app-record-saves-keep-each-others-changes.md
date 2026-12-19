### SAM's saves of an app keep what other saves changed meanwhile

- Every change of an app record takes one short record lock, reads the
  record as it is then and writes it back with only that change made. A
  long job, such as *Unpack Again*, a re-analysis, the change check, adding,
  updating or going back, hands in only the facts it learned. When what it
  learned them about no longer holds, for example because the AppImage file
  or the unpacked copy changed meanwhile, SAM saves none of them and says
  so: "APP changed while SAM looked at it; nothing was saved. Try again."
  Before, a save could write back a whole copy it had read earlier and undo
  what another part of SAM saved meanwhile, such as a "look at it first"
  mark.
- Only your confirmation clears a "look at it first" mark.
- A permission you grant while *Unpack Again* runs is no longer noted as a
  new need of the app, and a note about new needs that you confirm while it
  runs no longer comes back.
- The change check no longer marks an app *Missing* when you point SAM at
  the app's moved AppImage while the check runs.
- A change of an app whose record SAM cannot read saves nothing and names
  the record's file; a damaged record is moved aside, as before. Before, a
  long job saved its own copy over it.
- Adding an app never replaces a record that another SAM process saved
  under the same ID meanwhile: the add stops with an error and leaves that
  record as it is.
- The start's warning about a changed AppImage now says that the unpacked
  copy SAM starts may not be that file.
- A reset also takes off an argument that a listed repair step added, such
  as `--no-sandbox`.
- An older SAM that runs at the same time does not take the lock, so one
  of its saves can still undo a change this SAM saved; close old SAM
  windows after updating SAM.
- A save that waits more than 10 seconds for the lock stops with an error
  and saves nothing; the security page's *App records saved by two SAM
  processes at once* has the details.
