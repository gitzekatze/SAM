### SAM's upstream watch looks every day for a newer release of the D-Bus filter it ships

- SAM's AppImage brings its own copy of xdg-dbus-proxy, and an old AppImage
  keeps its old copy. SAM's upstream watch now checks every day whether
  upstream released a newer version than the one SAM ships, and opens one
  issue for it, so a fix reaches you with the next SAM update.
- The newest release is the highest version that is neither a draft nor a
  pre-release, so a later fix for an older series cannot hide it.
- The issue gets the label `security` as well when the release's title or
  notes contain a CVE number, a GHSA advisory number, the word "security"
  or a word that starts with "vulnerab", "exploit" or "bypass". An open
  issue gains the label when the notes match later.
- An issue closed while SAM still ships the older version is reopened, so
  closing it by mistake cannot silence the watch.
- The watch reads the version SAM ships from the same line the build uses.
  When it cannot read that version or cannot reach upstream's releases
  after one more try, the watch fails visibly instead of reporting nothing
  new. It reads GitHub with the workflow's own token, so other people's
  requests on GitHub's shared machines cannot make it fail.
- The weekly check of the release notes of the projects SAM builds on
  stays as it was.
