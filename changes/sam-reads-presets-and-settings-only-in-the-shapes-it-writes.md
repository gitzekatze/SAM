### SAM reads presets and settings only in the shapes it writes

- A preset that holds a setting in the flat form (`network = "full"`,
  `ssh = true` and the like directly under `[permissions]`) is no longer
  read. SAM 0.1.0 read a preset written wholly in that form, and ignored
  such a setting without a word beside tables such as
  `[permissions.network]`. In the presets folder the preset is moved aside
  as damaged, SAM names the file, the setting and the reason, and
  *Diagnostics* lists it; it is never listed or applied. Importing such a
  file is refused with the same reason. Write each group as a table of its
  own (`[permissions.network]` with `mode = "full"`), as SAM's own presets
  are.
- Saving a preset into the file of a preset SAM cannot read, a flat or a
  damaged one, first moves that file aside and names it; SAM 0.1.0 wrote
  over it.
- A theme name of SAM's window from before 0.1.0 (`breeze-light`,
  `breeze-dark`, `cachyos-neon`) is no longer turned into Light or Dark.
  It falls back to System, and `sam-jail` names the setting it reset;
  every other setting in the file stays.
- An app record whose network mode is `filtered`, which SAM 0.1.0 knew but
  enforced only as no network, is moved aside as damaged and named. A
  system bus set to `filtered` still loads as no access.
- A preset SAM 0.1.0 saved is still read with what it holds: its raw
  Bubblewrap arguments, saved under their old name `extra_backend_args`,
  stay (where a preset also holds `extra_bwrap_args`, both lists stay),
  and its network `filtered` is read as no network, as SAM 0.1.0 enforced
  it.
