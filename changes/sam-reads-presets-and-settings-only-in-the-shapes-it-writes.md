### SAM reads presets and settings only in the shapes it writes

- A preset in the flat form (`network = "full"`, `ssh = true` and the like
  directly under `[permissions]`), which SAM 0.1.0 also read, is no longer
  read. In the presets folder it is moved aside as damaged, SAM names the
  file and the reason, and *Diagnostics* lists it; it is never listed or
  applied. Importing such a file is refused with the same reason. Write
  each group as a table of its own (`[permissions.network]` with
  `mode = "full"`), as SAM's own presets are.
- A theme name of SAM's window from before 0.1.0 (`breeze-light`,
  `breeze-dark`, `cachyos-neon`) is no longer turned into Light or Dark.
  It falls back to System, and SAM names the setting it reset; every other
  setting in the file stays.
- The network mode `filtered`, which SAM 0.1.0 knew but never enforced, is
  no longer read. A preset or an app record that holds it is moved aside
  as damaged and named. A system bus set to `filtered` still loads as no
  access.
- Raw Bubblewrap arguments under the name SAM 0.1.0 saved them with
  (`extra_backend_args` in a preset) are no longer read, so such a preset
  applies without them. Their name is `extra_bwrap_args`.
