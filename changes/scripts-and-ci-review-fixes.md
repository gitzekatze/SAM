### SAM's checks and its release signing are harder to get around

- The approval check runs its checker outside the pull request's files, so
  code a change brings along cannot run inside it, and the owner's label
  counts only when it is set: after any change it must be set again. A
  change from another copy of SAM always needs the label, because its
  tests run its own code. It now also sees a
  protected test or watched file that was moved or deleted, a test switched
  off in a crate's build settings, and a decoy safety list placed next to
  the real one.
- Each test that may skip on a test machine is agreed for one reason only,
  and a failing skip check now fails its job. CI also tests on Ubuntu 26.04,
  and a new final check fails when a test that did not run on one machine
  ran on no other.
- The release key signs only files built from the signed tag's own commit:
  a tag moved on GitHub stops the signing. The release build checks that
  the tag names the version, and the documents give the full command to
  check where a release file came from.
- cargo-deny is now fetched like CI's other files fetched with curl:
  checked against a fixed checksum. Tools from pipx, cargo install and
  the SBOM action stay pinned by version only, and Rust, container images
  and distribution packages are not checked by checksum. The release waits for GitHub no longer than two hours, and the
  documents say exactly which systems each AppImage and each test job
  covers.
