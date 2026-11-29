### SAM's release tests check that its mounted AppImage speaks your language

Nothing changes for users; this is a test.

- Every release build now also runs SAM's finished AppImage mounted through
  FUSE, as you run it, on GitHub's own build machines, and checks that it
  speaks German when asked. The test of the finished AppImage runs only
  there, never on a developer's computer. The
  same AppImage run unpacked (`--appimage-extract-and-run`) must speak
  English, because SAM uses the translations inside its AppImage only when
  they lie on the read-only mount.
