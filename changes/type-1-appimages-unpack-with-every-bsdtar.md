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
  `bsdtar` sees only the image and unpacks it, with every version of
  libarchive, inside the same sandbox and within the same limits as
  before.
- When SAM cannot read the whole image for `bsdtar`, the unpack stops with
  an error instead of keeping what may be an incomplete app.
