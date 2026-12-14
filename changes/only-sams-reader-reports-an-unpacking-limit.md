### Only SAM's own reader can report an unpacking limit, and its words are cleaned

- SAM's own SquashFS reader ends with a special exit code when one of
  SAM's unpacking limits is reached, and SAM then stops the unpacking with
  the reader's last line as the reason. SAM took that code from any
  unpacking program, so a tool tricked by a crafted image, or the
  AppImage's own unpacker, could end the unpacking as a "limit" in words
  of its choosing. SAM now takes the code only from its own reader, and
  cleans the reader's words like any text from an AppImage (no markup, no
  hidden characters, at most 300 characters). From any other program the
  same code is a plain failure.
- The same holds for the reader's exit code for a full disk, and for
  Rust's words when the reader's address space runs out: from another
  program they are a plain failure, or an end by a signal. The
  AppImage's own unpacker cannot claim a full disk in words either; for
  it only less than 1 MiB left on the disk counts.
- Nor can the AppImage's own unpacker claim the size limit, which made
  SAM advise raising it for every later unpacking: its end by the size
  limit's signal, or its exit code 153, now gets the neutral message of
  an end by a signal, and its words "File too large" a plain failure.
  From SAM's reader and the tools they still mean the size limit.
- Three checks of the unpacking now have tests that fail when the check
  is missing: the free-space check before unpacking starts, the full disk
  recognised when a tool fails with less than 1 MiB left, and the
  two-step swap where the file system cannot swap two folders at once.
