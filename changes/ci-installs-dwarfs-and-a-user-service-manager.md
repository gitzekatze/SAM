### CI installs DwarFS and checks that it can give an unpacking a memory cgroup

- CI's test jobs now install DwarFS's own static build (`mkdwarfs` and
  `dwarfsextract`, version 0.15.10), for x86_64 and for ARM, so that a
  test can unpack a DwarFS AppImage with the tool SAM uses for it. Neither
  Ubuntu nor Debian packages DwarFS, so the file comes from DwarFS's
  release page and is checked against the SHA-256 that DwarFS's release
  notes list for it, which is written into the workflow, as for the other
  programs CI downloads. No test unpacks a DwarFS image yet.
- CI's test jobs now start a user service manager for the runner's
  account and then check that a temporary scope with a memory limit gets
  exactly that limit in its own cgroup. Where the check passes, the tests run with `SAM_REQUIRE_CGROUP=1`,
  so a test of the memory cgroup that cannot run fails instead of saying
  "not here". Where it does not, the job says so in a notice and does not
  fail; such tests then say "not here" in CI and run in the test VM only.
