### The guide names every menu cache that stays after uninstalling SAM

- After SAM changes a menu entry, it runs `update-desktop-database`,
  which rewrites its caches in `~/.local/share/applications/`.
  desktop-file-utils 0.29 writes `intent.cache` next to `mimeinfo.cache`.
  Both stay after uninstalling SAM, rewritten without SAM's entries; the
  user guide and the README named only `mimeinfo.cache`, and now name
  both.
- SAM's uninstall test lets these caches stay as one kind of file: a file
  `update-desktop-database` keeps in the menu folder, in its own format,
  whose name and text name no menu entry of SAM's, neither an app's nor
  SAM's own. Any cache that still names one of SAM's entries fails the
  test, as before, and so does a file named like one of them.
- The window's guide shows inline code without a space inside its grey
  background. With that space before a closing mark or another space,
  pango 1.52 laid some lines out wider than GTK 4.14 had measured them,
  and GTK reported overlapping widgets on Ubuntu 24.04; the guide's new
  sentence about the caches made it happen.
