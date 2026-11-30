### The jobs that build SAM's release never vouch for what they built

- The release build no longer adds GitHub's build provenance itself. Each
  architecture is built in a job of its own that may write nothing and
  only declares the checksum of every file it made. A separate job, which
  runs none of the build's code, adds the provenance only after the
  AppImages passed their tests, and only for files that are exactly the
  declared ones.
- The container tests check, right before they run, that the AppImages
  are exactly the declared ones, and build nothing themselves: the test
  app is made in a job of its own. An AppImage swapped by another job
  before the tests is never the one tested or vouched for. The test app
  itself is not compared.
- The software bill of materials gets its provenance the same way, and
  only under its own name.
- The draft release takes each build's files by name and only the files
  these checks passed; a file replaced afterwards stops the draft.
- CI's rule check accepts the release workflow, the release build and
  every other workflow that may write only as the reviewed files it has
  pinned, byte for byte, as plain files in git, and refuses any other
  entry in the workflow folder (a link or another file) but the read-only
  CI workflow.
