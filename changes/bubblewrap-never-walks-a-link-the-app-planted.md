### Bubblewrap never walks a link the app planted in a folder it can write

- Bubblewrap before 0.12.0 follows a link it meets on the way to a place
  it makes while it sets up a sandbox, and so makes folders or files
  outside the sandbox, where the link leads. An app could leave such a
  link in its private home, or in the layer that takes the changes to its
  writable app folder, for its next start.
- Before Bubblewrap runs, SAM now looks at every place Bubblewrap makes in
  those two folders, one part at a time, without following any link. A
  link there stops the start, and SAM names it and says what you can do;
  SAM's own link from an earlier start passes. The start, the sandbox
  check and `sam-jail command` stop alike, and a stopped start keeps the
  record of the last start that ran.
- The raw Bubblewrap argument `--args`, which reads more arguments from a
  descriptor SAM cannot see, now stops the start.
- Not covered: a second running copy of the app can still plant a link in
  the moment between SAM's look and Bubblewrap's setup. Bubblewrap 0.12.0
  closes that.
