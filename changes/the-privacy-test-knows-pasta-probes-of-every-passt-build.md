### The privacy test recognises pasta's probes in newer passt releases

- SAM's test that the everyday commands make no internet connection lets
  pasta's `--help` and `--version` open a socket to probe the kernel,
  because that socket connects nowhere. It recognised the probe by one
  pasta release's exact behaviour. pasta 2026_12_04, where `pasta` is a
  link to `passt`, starts itself again as `passt.avx2` and probes with one
  TCP socket of each internet family, so the test failed although no
  command went online.
- The test now recognises passt's program started by the name `pasta`,
  with only `--help` or `--version`, and lets it open TCP sockets of
  either internet family. A file named like passt's builds (`passt.…`)
  counts only right after the same process ran the file `pasta` with the
  same arguments, as pasta does when it starts itself again. As before,
  that process may not connect or send on any of them, nor connect to any
  internet address. SAM itself does not change.
- The test also checks three things it did not check before. The probe's
  threads and children, which share or inherit its sockets, may not use
  them or connect to any internet address either. A bind, listen, accept
  or write on a probe socket is now traced and counts as a use, as a
  connect or a send already did. And the probe, its threads and its
  children may not listen or accept on any socket, or connect or send to
  an internet address on any socket, so a copy of a probe socket is
  covered too.
