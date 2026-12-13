### SAM no longer reads app records saved by an older version

- App records of an older format (from SAM 0.1.0, which could list repair
  steps by name only) are no longer read. SAM leaves each record untouched:
  it is not shown, nothing saves over it, and the app does not start from
  it, also not from its old menu entry. `sam-jail list` names each such
  record, and a start or command by its ID says why and how to go on. With
  `--json`, that error carries the code `older-format`; an error about the
  settings file or an app record from a newer SAM now carries the code
  `newer-format`.
- A start from a menu entry or from SAM's window takes the app's exact ID
  only. When that app's record is gone, or was moved aside as damaged, the
  start stops and says so; it no longer starts another app whose ID begins
  with the same letters. `sam-jail run` still finds an app by a part of its
  ID or its name.
- Add the app again to use it: it becomes a new app with a new ID and a
  private folder of its own. To remove the old app, delete its record
  (`~/.local/share/sam/apps/<id>.json`) and its menu entry
  (`~/.local/share/applications/sam-<id>.desktop`); *Data of removed
  sandboxes* and *Remove unused unpacked copies* in Diagnostics then offer
  its other files.
- Settings and presets of an older format are still read. SAM keeps the
  settings file's original once, as `config.toml.format<N>.bak` beside it
  (`config.toml.format0.bak` for the settings of SAM 0.1.0), and saves the
  file in the new format with the next change.
