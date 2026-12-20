### CI no longer turns green without the tests

- A change to `docs/contracts.toml`, which is built into SAM, runs the
  tests.
- The desktop test goes by cargo's exit status.
- The nightly early warning fails instead of skipping where Bubblewrap is
  broken.
