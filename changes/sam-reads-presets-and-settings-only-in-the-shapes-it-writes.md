### SAM reads presets and settings only in the shapes it writes

- A preset that holds a setting in the flat form (`network = "full"`,
  `ssh = true` and the like directly under `[permissions]`) is no longer
  read. SAM 0.1.0 read a preset written wholly in that form, and ignored
  such a setting without a word beside tables such as
  `[permissions.network]`. The same holds for a preset whose `permissions`
  is no table at all (`permissions = "x"`, `[[permissions]]`), which SAM
  read before as the default permissions without a word. In the presets
  folder the preset is moved aside as damaged where SAM can write the
  presets folder, and *Diagnostics* lists the file; otherwise it is left
  in place. Either way `sam-jail` names the file, the setting and the
  reason, and the preset is never listed or applied. Importing such a file is refused
  with the same reason. Write each group as a table of its own
  (`[permissions.network]` with `mode = "full"`), as SAM's own presets
  are.
- SAM reads a preset's format number before anything else in the file.
  A preset of a newer SAM is named as such and stays as it is, also when
  its `[preset]` table holds a value this SAM does not know, such as a
  new risk word; SAM no longer moves such a preset aside as damaged.
- A preset whose text is not UTF-8 counts as damaged: TOML is UTF-8 by
  definition, and no SAM writes anything else. Like any other preset SAM
  cannot parse, it is moved aside where SAM can write the presets folder,
  and *Diagnostics* lists it; otherwise it is left in place. Either way
  `sam-jail` names it.
  Before, SAM skipped it with a line on standard error each time it
  listed the presets, and never moved it aside.
- Saving a preset writes into its file only when the file is missing,
  holds the same preset, or holds text SAM cannot parse as a preset (a
  flat or a broken one, or text that is not UTF-8); such a file is first
  moved aside and named. Over any other file, a preset of a newer SAM or
  a file SAM cannot open or move aside, SAM refuses, names the file and
  saves nothing. Deleting a preset refuses for the same files and for a
  file that holds another preset than the one named, and leaves each as
  it is; it moves a file SAM cannot parse aside and names it instead of
  deleting it. SAM 0.1.0 wrote over each of these files, and deleted
  each, wherever it could write into the folder.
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
  network `filtered` is read as no network, as SAM 0.1.0 enforced it. So
  is a value given to `set` or `group set` in SAM 0.1.0's names: a whole
  `advanced` group with `extra_backend_args`, and `filtered` for the
  network, as a whole `network` group or as `network.mode`; raw arguments
  in such a value are refused, as under their new name. One rule reads
  both names for every such input. `set`, `group set` and `get` refuse
  the key `advanced.extra_backend_args` itself, and the message names its
  new name, `advanced.extra_bwrap_args`. `group set` answers with the
  value it stored, as `set` does: `filtered` is answered as `none`, in
  its text and in its JSON.
