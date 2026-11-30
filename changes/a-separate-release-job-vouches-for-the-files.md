### The jobs that build SAM's release never vouch for what they built

- The release build no longer adds GitHub's build provenance itself. Each
  architecture is built in a job of its own that may write nothing and
  only declares the checksum of every file it made. A separate job, which
  runs none of the build's code, adds the provenance only after the
  AppImages passed their tests, and only for files that are exactly the
  declared ones.
- The container tests check first that they test exactly the declared
  files, so a file swapped after the tests is never vouched for.
- The software bill of materials gets its provenance the same way, and
  only under its own name.
- The draft release takes each build's files by name and only the files
  these checks passed; a file replaced afterwards stops the draft.
- CI's rule check refuses a job that may vouch for files when it has a
  checkout, uses another action, runs a command outside a short list, or
  uses one of the ways the check knows to turn text into code or to make a
  program load a file.
