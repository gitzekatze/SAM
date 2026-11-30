### SAM's upstream watch looks every day for a newer release of the D-Bus filter it ships

- SAM's AppImage brings its own copy of xdg-dbus-proxy, and an old AppImage
  keeps its old copy. SAM's upstream watch now checks every day whether
  upstream released a newer version than the one SAM ships, and opens one
  issue for it, so a fix reaches you with the next SAM update.
- The issue is marked as a security issue when the release notes name a
  security fix.
- The watch reads the version SAM ships from the same line the build uses.
  When it cannot read that version or cannot reach upstream's releases,
  the watch fails visibly instead of reporting nothing new.
- The weekly check of the release notes of the projects SAM builds on
  stays as it was.
