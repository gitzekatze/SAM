### The release key is unlocked only for each signature

- The release scripts keep SAM's release key locked while SAM is built and
  tested. GnuPG asks for its passphrase twice, right before the tag is
  signed and right before the AppImages are sealed, and forgets it right
  after each signature. Before, the release asked once at its start and
  kept the key unlocked for one to two and a half hours, while build code
  ran on the maintainer's computer.
- The scripts make GnuPG forget the passphrase before any build code runs
  and whenever they stop, a closed terminal, Ctrl-C or a TERM signal
  included, and count it as forgotten only when GnuPG's agent says so.
  A stopped release no longer goes on after Ctrl-C.
- The signed tag vouches only for the release's own changes: a file that
  build code changed during the release stops the release with the file's
  name, before the key is unlocked and before anything is pushed.
- The release key signs only the tag on the maintainer's computer and,
  after GitHub's release build, the draft's files. The release script no
  longer signs the files it built itself, and the AppImage build refuses
  the release key.
- The signing script accepts GitHub's build provenance for a file only
  when it names that very file: a statement made for another file of the
  release no longer vouches for a file with the same content.
