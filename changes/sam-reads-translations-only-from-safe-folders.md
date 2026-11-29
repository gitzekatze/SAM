### SAM reads translations only from folders that apps cannot change

- SAM uses the translations next to its programs only when you cannot
  change them, nor any folder on their way, or when they lie inside SAM's
  own AppImage, mounted read-only. An app with write access to your home
  can no longer reword SAM's questions and refusals with a translation of
  its own.
- A SAM you built and installed into your home folder now speaks English,
  unless its translations are installed for the whole system
  (`sudo make install PREFIX=/usr`). SAM's AppImage run unpacked
  (`--appimage-extract-and-run`) speaks English for the same reason.
