### CI installs DwarFS and checks that it can give an unpacking a memory cgroup

- CI's test jobs now install DwarFS's own static build (`mkdwarfs` and
  `dwarfsextract`, version 0.15.10), for x86_64 and for ARM, so that a
  test can unpack a DwarFS AppImage with the tool SAM uses for it. Neither
  Ubuntu nor Debian packages DwarFS, so the file comes from DwarFS's
  release page and is checked against the SHA-256 that DwarFS's release
  notes list for it, which is written into the workflow, as for the other
  programs CI downloads. The programs go into `/usr/bin`, never over a
  file already there, and the step checks that SAM may run them: root
  owns each program and every folder above it, and the runner's account
  may write none of them. No test unpacks a DwarFS image yet.
- CI's test jobs now start a user service manager for the runner's
  account and make the check that SAM's unpacking will make once its
  memory limit is built: a temporary scope of that
  manager must show exactly the memory limit asked and no swap in its own
  cgroup. The tests then run with `SAM_REQUIRE_CGROUP=1`, so a test of the
  memory cgroup that cannot run fails instead of saying "not here". If the
  check fails, the step fails and names the part that failed. Running
  those tests only in the test VM was planned for a CI that cannot give a
  scope a memory limit; every runner kind CI uses can.
