### SAM limits the memory of an unpacking as a whole, where the system offers a cgroup

- An unpacking program could use up the computer's memory without
  passing SAM's limit: the limit counted each process on its own, and
  files written to the unpack sandbox's `/tmp` or `/dev/shm` live in
  memory and counted against no limit at all. Where the user's service
  manager gives a temporary scope a memory limit, every unpacking program
  (SAM's own reader, `unsquashfs`, `bsdtar`, `dwarfsextract` and the
  AppImage's own unpacker) now starts in one, through `systemd-run --user
  --scope`, with `extraction.max_memory_mb` as its limit (4 GiB by
  default) and no swap. The scope counts all its processes and the memory
  files they write.
- SAM checks first, once per run and limit, that such a scope really gets
  its limit: a probe reads the limit and the swap limit from the scope's
  own cgroup files. Where it finds anything else (no `systemd-run`, no
  user service manager, a limit ignored), SAM starts the programs without
  a scope, so a `systemd-run` that cannot make one is never taken for a
  failed tool. `sam-jail doctor` names the limit in force.
- Every unpacking program also gets an address space of 8 GiB, or
  `extraction.max_memory_mb` when that is higher. Before, the setting was
  the address space itself.
- The unpack sandboxes no longer have a writable folder in memory: `/tmp`
  and `/dev` are read-only, and `TMPDIR` points into the unpacking's own
  folder. A tool's error output goes through a pipe, of which SAM keeps
  the first 16 KiB, instead of a file in the computer's temporary folder.
- An unpacking program ended by a signal, as at the memory limit, now
  stops the unpacking like a limit. SAM no longer tries the next tool or
  asks to let the AppImage unpack itself after such an end.
