### Type 1 AppImages unpack again where bsdtar takes them for 7-Zip archives

- With libarchive 3.8.11 (found on an up-to-date Arch-based system),
  `bsdtar` read every type 1 AppImage as a self-extracting 7-Zip archive,
  because the file starts with the AppImage's own program, and stopped
  with "Couldn't find out 7-Zip header". SAM then could not unpack any
  type 1 AppImage on such a computer and asked to let the AppImage unpack
  itself instead, which runs the AppImage's own code.
- SAM now gives `bsdtar` the AppImage's ISO 9660 image on its standard
  input, with the image's first 32 KiB as zeros. ISO 9660 keeps no part of
  the file system there; a type 1 AppImage keeps its program there. So
  `bsdtar` no longer sees the program that led it to the 7-Zip format, and
  unpacks the image inside the same sandbox and within the same limits as
  before.
- What this does not cover: `bsdtar` now reads the image once, from front
  to back. An image whose directory comes after the body of a file it
  names would need a step back, which a pipe does not allow; libarchive
  then skips that file and `bsdtar` fails, so SAM asks whether the
  AppImage may unpack itself. Where `bsdtar` did not take type 1
  AppImages for 7-Zip archives, it read such an image from the file and
  unpacked it before this change. libarchive's own comments call such
  layouts very unusual.
- When `bsdtar` stops before it has read the whole image (at one of SAM's
  limits, or because it cannot open it), SAM reports it as with every
  other unpacking tool. An image from which `bsdtar` unpacks nothing
  counts as a failure, not as an empty app. When
  SAM cannot read the whole image for `bsdtar`, or the AppImage changes
  while SAM hands it over, the unpack stops with an error instead of
  keeping what may be an incomplete app.
