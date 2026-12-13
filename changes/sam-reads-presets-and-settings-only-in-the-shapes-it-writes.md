### SAM reads presets and settings only in the shapes it writes

- A preset that holds a setting in the flat form (`network = "full"`,
  `ssh = true` and the like directly under `[permissions]`) is no longer
  read. SAM 0.1.0 read a preset written wholly in that form, and ignored
  such a setting without a word beside tables such as
  `[permissions.network]`. The same holds for a preset whose `permissions`
  is no table at all (`permissions = "x"`, `[[permissions]]`), which SAM
  read before as the default permissions without a word. In the presets
  folder the preset is moved aside
  as damaged, `sam-jail` names the file, the setting and the reason, and
  *Diagnostics* lists the file; the preset is never listed or applied.
  Importing such a file is refused with the same reason. Write each group
  as a table of its own (`[permissions.network]` with `mode = "full"`), as
  SAM's own presets are.
- Saving a preset writes into its file only when the file is missing,
  holds the same preset, or holds text SAM cannot parse as a preset (a
  flat or a broken one); such a file is first moved aside and named. Over
  any other file, a preset of a newer SAM, text that is not UTF-8, or a
  file SAM cannot open or move aside, SAM refuses, names the file and
  saves nothing. SAM 0.1.0 wrote over all of them.
- A theme name of SAM's window from before 0.1.0 (`breeze-light`,
  `breeze-dark`, `cachyos-neon`) is no longer turned into Light or Dark.
  It falls back to System, and `sam-jail` names the setting it reset;
  every other setting in the file stays.
- The network mode `filtered`, which SAM 0.1.0 knew but enforced only as
  no network, is no longer read in app records. An app record of the
  current format changed by hand to hold `filtered` is moved aside as
  damaged and named; a record of SAM 0.1.0 is not read at all. A system
  bus set to `filtered` still loads as no access.
- A preset SAM 0.1.0 saved, and a permission set or preset handed to
  `sam-jail` as JSON as a script written for SAM 0.1.0 sends it
  (`profile set`, `profile change`, `group restore`, `preset put`,
  `evaluate`, and `add`, `preview` and `verify` with
  `--permissions-stdin`), are still read with what they hold: raw
  Bubblewrap arguments under their old name `extra_backend_args` stay
  (where `extra_bwrap_args` is there too, both lists stay), and the
  network `filtered` is read as no network, as SAM 0.1.0 enforced it. One
  rule reads both names for every such input.
