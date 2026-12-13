### SAM's tests plant a broken sandbox through a stand-in Bubblewrap

- The tests that show what SAM does when a sandbox gives the app more than
  its settings say (the sandbox check reports it, `sam-jail verify` ends
  with exit code 3, `sam-jail run` and a start from the menu refuse the
  app, and Landlock still refuses writing to a folder granted read-only
  that a mount shows writable) plant that sandbox through a stand-in
  Bubblewrap that exists only for tests (`tests/stand-in-bwrap.sh`). They
  use no setting of the app for it. In SAM 0.1.0, the sandbox check's test
  planted it through the app's raw Bubblewrap arguments.
- The stand-in adds its words only to the start of an app and to the
  sandbox check, right before the read-only remounts that end SAM's
  options, and passes every other call to the real Bubblewrap unchanged.
  Each test checks that the words were planted, and the stand-in stops a
  start whose arguments do not end the way it expects, so a test can
  neither pass without its plant nor plant somewhere else. A test of the
  stand-in on its own checks each of these: what it passes on unchanged,
  where it puts the words, when it writes its marker, and that a start in
  another layout stops it with exit code 97 before anything runs.
- This is a change of the tests alone. Nothing changes for people using
  SAM.
