### SAM offers *Your files* where an app would get the whole home

*Full home access* is now called *Whole home, with hidden settings*, and
SAM offers *Your files* in its place where it can:

- In the window's Files group, the whole home sits right below *Your
  files*, with its access and its three key switches. Turning it on asks
  as before, and the question offers *Your Files* first: choosing it turns
  *Your files* on at the access the whole home would have had (a higher
  one *Your files* already has stays) and leaves the whole home off.
  *Cancel* changes nothing.
- The page of an app that has the whole home shows a note with *Use Your
  Files*. SAM never makes this change by itself. Where the change adds
  *Your files* (rated Think twice), the click asks first, as any change
  that adds such a grant, and the question names what the change takes
  away. Read-only stays read-only, read and
  write stays read and write, and every other setting stays as it was; the
  key switches stay stored but count only with the whole home. The app
  then keeps its own settings in its own folder, so it may start with
  fresh settings.
- The page names what the app saved directly at the top of its home
  folder at its last start with *Your files* (the first five names, then
  how many more): it is in *Files This App Saved*.
- When an app reports that it could not open a file directly in your home
  folder whose name does not start with a dot, SAM no longer only refuses
  it as too broad: to an app that has neither *Your files* nor the whole
  home, the repair steps offer *Your files, read-only*. It is rated Think
  twice and comes from the app's own words, so SAM always asks first, in
  the window and on the command line. It never offers read and write or
  the whole home there.
- The whole home's texts call SAM's locks and hiding a safety net, not a
  wall. Its warning now has the level of its rating: read-only, it is a
  Think twice warning that says the app can change nothing through the
  home; read and write, it stays Dangerous and says that a file another
  program replaces while the app runs is not covered until the app's next
  start.
- The security documentation's section on the whole home has the new
  name, and the threat model has a new row for these changes and one that
  corrects the row on a signal an app sends to its whole process group:
  started on SAM's terminal, that signal reaches SAM's own child, the
  outer Bubblewrap, which ends the app's sandbox, but never ends SAM
  itself.

Not covered: the command line offers no *Your files* in place of the
whole home, and with the whole home writable SAM's protections stay a
safety net.
