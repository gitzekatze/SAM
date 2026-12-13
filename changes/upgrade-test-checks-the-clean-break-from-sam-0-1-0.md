### The upgrade test checks the clean break from SAM 0.1.0

- The release's upgrade test (`tests/upgrade/run.sh`) chooses its mode
  from the two source trees: the file format the last release writes
  against the oldest app record format the new SAM reads. A number it
  cannot read stops the test with an error.
- From SAM 0.1.0 it runs in break mode. It checks that the new SAM reads
  none of the old app records and leaves each byte for byte as it was,
  names each in `sam-jail list`, and starts nothing from an old app, from
  the command line or from an old menu entry. The old preset is still read,
  its network "filtered" as no network and its raw Bubblewrap arguments as
  the raw-argument setting; the settings are kept; and each AppImage added
  again becomes a new app that passes the sandbox check and starts.
- From every later release it checks, as before, that the new SAM keeps
  the apps with their permissions, the preset and the settings, and still
  starts the apps.
- The release guide (`docs/releasing.md`) describes both modes.
