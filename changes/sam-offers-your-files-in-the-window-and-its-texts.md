### SAM offers *Your files* where an app would get the whole home

*Full home access* is now called *Whole home, with hidden settings*, and
SAM offers *Your files* in its place where it can:

- In the window's Files group, the whole home sits right below *Your
  files*, with its access and its three key switches. Turning it on asks
  as before, and the question offers *Your Files* in its place and says
  what each answer gives, *Your files* with its access in words. Choosing
  *Your Files* turns *Your files* on at the access the whole home would
  have had (a higher one *Your files* already has stays) and leaves the
  whole home off. *Cancel* is the default answer and changes nothing.
- *Your files* also shows your user folders kept outside your home folder
  and the places outside your home folder that links at the top of your
  home folder lead to, at every start, which the whole home alone does not
  show. Every question before *Your files* is turned on or its access
  raised says so: in the window (also before a preset, in *Confirm
  Settings* after a change made outside SAM, and before switching off
  repair steps), in the repair step's offer, and on the command line (the
  refusal without `--yes`, also of `preset apply` and `repair --undo` and
  `--undo-step`).
- A user folder set to *No access* is not set on its own: while *Your
  files* is on, it is shown at most at *Your files*' access, by its rules;
  with the whole home too, one in your home folder that these rules
  restrict or leave out is shown at the whole home's access; with only the
  whole home, the whole home shows it where it lies in your home folder.
  Its row now says so instead of "hidden".
- The page of an app that has the whole home shows a note with *Use Your
  Files*. SAM never makes this change by itself. Where the change adds
  *Your files* (rated Think twice), the click asks first, as any change
  that adds such a grant, and the question names what the change takes
  away. Inside the home, read-only stays read-only and read and write
  stays read and write, and every other setting stays as it was; the key
  switches stay stored but count only with the whole home. The app then
  keeps its own settings in its own folder, so it may start with fresh
  settings.
- While SAM keeps the app's own home between starts (the default), after
  a start that ran without another start of the app, the page names what
  the app saved directly at the top of its home folder with *Your files*
  (the first five names, then how many more): it is in *Files This App
  Saved*. A start's record keeps at most 100 such names and counts the
  rest, so an app that makes many cannot grow it.
- When an app reports that it could not open a file directly in your home
  folder whose name does not start with a dot and that is no sensitive
  place, SAM no longer only refuses it as too broad: to an app that has
  neither *Your files* nor the whole home, the repair steps offer *Your
  files, read-only*. It is rated Think twice and comes from the app's own
  words, so SAM always asks first, in the window and on the command line.
  It never offers read and write or the whole home there.
- The whole home's texts call SAM's locks and hiding a safety net, not a
  wall. Its warning now has the level of its rating: read-only, it is a
  Think twice warning that says the app can change nothing through the
  home; read and write, it stays Dangerous and says that a file another
  program replaces while the app runs is not covered until the app's next
  start.
- A question in the settings editor that is answered after the page read
  the app's settings anew (they changed elsewhere while it was open) now
  saves nothing and says so. Before, its change held the older values and
  could write one back over a change made elsewhere, such as "your files"
  turned off on the command line.
- The security documentation's section on the whole home has the new
  name, and the threat model has a new row for these changes and one that
  corrects the row on a signal an app sends to its whole process group:
  started on SAM's terminal, that signal reaches SAM's own child, the
  outer Bubblewrap, which ends the app's sandbox, but never ends SAM
  itself.

Not covered: the questions name the kind of place outside the home, not
each place, and a link added later at the top of the home is shown at
later starts. `sam-jail set APP filesystem.home true` and a preset that
holds the whole home offer no *Your files* in its place. Turning
compatibility mode off with its own switch, and a failed start that takes
back the repair steps on trial, can put back a higher *Your files* without
a question. With the whole home writable, SAM's protections stay a safety
net.
