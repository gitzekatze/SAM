### SAM's preview of an AppImage writes no file, and its answer is cleaned

- The sandbox that reads an AppImage's name and icon for the overview has
  no writable folder any more. Its reader answers on its standard output,
  and SAM reads at most 64 KiB of names and text plus one icon's limit of
  it. Before, the reader wrote its answer into a folder of SAM's in the
  temporary folder, which a crafted image could fill.
- The name, description and other text of that answer are cleaned by the
  same rule as an unpacked app's desktop file: markup and hidden
  characters removed, lengths capped (the description to 300 characters),
  and no path of SAM's own icon cache taken from it.
- The preview's memory test now checks that its test program really ran,
  so it can no longer pass where that program is missing.
- `sam-jail doctor` and the records of the outside world name DwarFS's
  version, which its help shows; before, it stayed unknown.
- The threat model's row on unpacking says which memory limit holds where
  and names the tests that prove the new unpacking limits, and the file
  that judges links in an unpacked app counts as critical code.
