### SAM's checks and its release signing are harder to get around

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
