### SAM no longer advises a setuid Bubblewrap

- On systems that switch user namespaces off, SAM advised installing
  Bubblewrap setuid and said this would give that right to Bubblewrap
  alone. That was wrong: every program on the computer can run a setuid Bubblewrap with
  root's rights, so each of its flaws lets any program become root. SAM now
  says plainly that it cannot build a sandbox on such a system, and that a
  deliberate hardening is right to keep.
- `sam-jail doctor` and the window's system check now warn when Bubblewrap
  is installed setuid, name the risk for the whole computer and say how to
  put back the normal Bubblewrap. SAM still uses a setuid Bubblewrap that
  is already there, because refusing it would not remove the risk.
- Where user namespaces are switched off and only a setuid Bubblewrap
  works, the system check no longer calls user namespaces "enabled".
