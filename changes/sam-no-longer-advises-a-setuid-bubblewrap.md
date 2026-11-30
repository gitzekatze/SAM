### SAM warns about a setuid Bubblewrap and never advises one

- Where user namespaces are switched off, SAM now says plainly that it
  cannot build a sandbox there, and that a deliberate hardening is right to
  keep. It advises no way around it: switching user namespaces on opens
  them to every program, and every program on the computer can run a
  setuid Bubblewrap with root's rights, so each of its flaws would let any
  program become root.
- `sam-jail doctor` and the window's system check now warn when Bubblewrap
  is installed setuid, name the risk for the whole computer and say how to
  put back the normal Bubblewrap. SAM does not refuse a setuid Bubblewrap
  that is already there, because that would not remove the risk.
- With `user.max_user_namespaces = 0`, which stops root too, SAM no longer
  counts on a setuid Bubblewrap: it says right away that it cannot build a
  sandbox there, instead of failing at each start.
- Where only `kernel.unprivileged_userns_clone = 0` is set and a setuid
  Bubblewrap is there, the system check no longer calls user namespaces
  "enabled".
- The system check's sandbox test now passes the user namespace options of
  SAM's own sandboxes, so it no longer shows a working sandbox where those
  options keep SAM's sandboxes from starting.
