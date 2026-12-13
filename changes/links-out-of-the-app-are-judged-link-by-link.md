### SAM judges links in an unpacked app link by link and reads none that leads out of it

- When SAM unpacks an AppImage, it removes links that lead out of the
  app. It judged each link by its own text, so a chain of links could
  still lead out: with `a/up` pointing to `..`, a link to `a/up/..` reads
  as a place inside the app but leads one folder above it. SAM now follows
  each link inside the app's folder, one link at a time as the system
  would, and removes it when it climbs above the app's folder or goes
  round in a loop. A link to an absolute path stays, as before: it means
  something only inside the app's sandbox, and SAM never follows it
  outside one.
- When SAM looks at an unpacked app to recommend its permissions, it reads
  the app's start files (`AppRun`, `AppRun.env`, `.env` and the scripts in
  `apprun-hooks`) and Qt's Wayland plugins. It followed links there, so a
  link in the app could make SAM read a file of the computer outside any
  sandbox, and a Qt plugin that was a link to a file outside the app made
  SAM take the app for one that can use Wayland. SAM now reads these files
  only where the same link-by-link walk keeps them inside the app.
