### SAM's texts say what to do when its own D-Bus filter is missing

- When the D-Bus filter is missing, the app page, Bubblewrap's status and
  the note of a start now say what to do for the kind of SAM you run, as
  `sam-jail doctor` does. The AppImage and `make install` bring their own
  filter, so SAM asks you to download or install SAM again there, and no
  longer to install xdg-dbus-proxy, which SAM would not use. A developer
  build asks you to build SAM's copy with `scripts/build-dbus-proxy.sh`,
  or, where `SAM_DBUS_PROXY` is set, to point it at a working copy by its
  absolute path. `cargo install` and SAM's packages for a distribution
  still name the system's xdg-dbus-proxy.
- When the filter is there but is not running for a start, the start's
  note no longer suggests installing it.
- When the filter is there but this computer has no session bus, the
  start's note now says that the session D-Bus socket was not found,
  instead of only that no filter is running.
