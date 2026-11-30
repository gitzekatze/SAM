### SAM's AppImage and `make install` bring their own fixed D-Bus filter

- SAM's AppImage and `make install` now bring their own copy of
  xdg-dbus-proxy 0.1.9, the filter between an app and the desktop's
  services (notifications, the tray, file dialogs), built from upstream's
  fixed release. Older copies, which several distributions still ship, let
  an app slip a message disguised as a reply past the filter, or overhear
  messages meant for others.
- The release, `make` and SAM's tests build this copy with one script,
  which refuses a download that differs from the pinned one and stops
  when any of upstream's tests fails or is skipped.
- Every release attaches the source of this copy and the script that
  builds it; the list of third-party licenses and the release's software
  bill of materials name it.
