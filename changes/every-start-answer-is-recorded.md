### SAM's tests record every answer a start gives about your files

Nothing changes for users; these are tests.

- Two new tests write down what SAM decides about your files at each
  start, for 51 kinds of starts: a private home or the whole home, user
  folders and extra folders inside and outside the home, links in the
  home, files opened with the app, SAM's own folders and settings
  folders moved elsewhere. They record what the sandbox shows and at
  which access, what it keeps read-only or hides, what SAM prepares and
  watches in a writable home and what the start tells you.
- For the same starts they record what the sandbox check expects, which
  folders the second barrier (Landlock) lets the app write, what a
  terminal app's start line names and what the app's page warns about.
- A later change to SAM that alters any of these answers makes the tests
  fail at the first answer that changed, so each change has to name what
  it changes.
