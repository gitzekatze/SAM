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
- SAM checks first, once per SAM process and limit, that such a scope
  really gets its limit (a failed check holds until SAM restarts): a probe reads the limit and the swap limit from the scope's
  own cgroup files. Where it finds anything else (no `systemd-run`, no
  user service manager, a limit ignored), SAM starts the programs without
  a scope, so a `systemd-run` that cannot make one is never taken for a
  failed tool. `sam-jail doctor` and the unpacking's log name the limit
  in force and, without a cgroup, which part failed. The scopes are named
  `sam-unpack-…`.
- Every unpacking program also gets an address space of 8 GiB, or
  `extraction.max_memory_mb` when that is higher. Before, the setting was
  the address space itself, 4 GiB by default. Where there is no cgroup,
  that address-space limit is all that holds: each program may now use
  8 GiB instead of 4 GiB, a setting below 8 GiB limits nothing, a
  setting of 0 no longer means "no limit", and the limit still counts
  each process on its own and no number of processes. The security page
  names these limits.
- The unpack sandboxes' syscall filter now refuses `memfd_create`,
  `memfd_secret` and `shmget` ("not implemented"): the address-space
  limit does not count memory a program keeps in a memory file or in
  System V shared memory. A program then uses a temporary file in the
  unpacking's own folder, which the size limit and the free-space check
  count; an AppImage whose runtime runs its unpacking helper from a
  memory file, as uruntime does, runs it from that folder instead. Apps
  keep all three calls. Kernel memory such as pipe buffers and System V
  message queues still lies outside the address-space limit, bounded by
  the descriptor limit and per sandbox.
- The unpack sandboxes no longer have a writable folder in memory: `/`,
  `/tmp` and `/dev` are read-only, and `TMPDIR` points into the
  unpacking's own folder. A tool's error output goes through a pipe, of
  which SAM keeps the first 16 KiB, instead of a file in the computer's
  temporary folder.
- An unpacking program ended by a signal SAM did not send now stops the
  unpacking. SAM no longer tries the next tool or asks to let the
  AppImage unpack itself after such an end. Its message names the signal
  but no limit, and gives no advice to raise one, since SAM cannot tell
  the memory cgroup's kill from a crash or a program that ended itself.
