### The guide and the window say exactly what the sandbox check changes

- The guide said a folder the sandbox check tries to write only gets an
  invisible temporary file. On a file system that cannot make invisible
  files, the check may instead create a hidden file (its name starts with
  a dot), `.sam-check-<number>`, in a folder the app may write to, and
  deletes it at once. The guide and the security page now say so, as the
  README already did.
- The guide and the app page's *Test* section said nothing is changed.
  They now say that the check changes none of your files, and that the
  short start of the app that follows is a real start, with the app's own
  settings.
