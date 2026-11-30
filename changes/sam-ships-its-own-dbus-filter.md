### SAM's AppImage and `make install` bring their own fixed D-Bus filter

- SAM's AppImage and `make install` now bring their own copy of
  xdg-dbus-proxy 0.1.9, the filter between an app and the desktop's
  services (notifications, the tray, file dialogs), built from upstream's
  fixed release. Older copies, which several distributions still ship, let
  an app slip a message disguised as a reply past the filter, or overhear
  messages meant for others.
- The release, `make` and SAM's tests build this copy with one script,
  which refuses a download that differs from the pinned one and, wherever
  upstream's tests run (always for the release and in CI), stops when any
  of them fails or is skipped.
- Every release attaches the source of this copy and the script that
  builds it; the list of third-party licenses and the release's software
  bill of materials name it.
- SAM now uses only that copy wherever it brings one: beside its programs
  in the AppImage and after `make install`, protected like them at every
  start, and never the system's copy or one found anywhere else. Without
  it, apps with filtered D-Bus get no session bus. `cargo install` and
  SAM's packages for a distribution keep using the distribution's copy.
- `sam-jail doctor` says which copy SAM uses and its version, and when the
  copy is missing, what to do for that kind of install.
- `sam-jail doctor` also warns when SAM's own copy does not start, for
  example on a system whose GLib is older than 2.76.
- Built from the source on your own computer, `make` builds the copy
  without upstream's tests, which start a D-Bus daemon of their own: SAM's
  CI and release always run them, and so does a build in a container.
