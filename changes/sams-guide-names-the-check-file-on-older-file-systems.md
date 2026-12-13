### The user guide names the file the sandbox check makes on file systems without invisible files

- The guide said a folder the sandbox check tries to write only gets an
  invisible temporary file. On a file system that cannot make one, a
  folder the app should not write to gets a hidden `.sam-check-<number>`
  file instead, which the check deletes at once. The guide and the
  security page now say so, as the README already did.
