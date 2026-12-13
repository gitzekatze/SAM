### The guide names every menu cache that stays after uninstalling SAM

- After SAM changes a menu entry, it runs `update-desktop-database`,
  which rewrites its caches in `~/.local/share/applications/`. Newer
  versions of desktop-file-utils (0.29 here) write `intent.cache` next to
  `mimeinfo.cache`. Both stay after uninstalling SAM, rewritten without
  SAM's entries; the user guide and the README named only
  `mimeinfo.cache`, and now name both.
- SAM's uninstall test lets these caches stay as one kind of file: a file
  `update-desktop-database` keeps in the menu folder, in its own format,
  that names no menu entry of SAM's. Any cache that still names one of
  SAM's entries fails the test, as before.
