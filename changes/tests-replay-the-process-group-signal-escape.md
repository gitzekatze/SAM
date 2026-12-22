### Tests now replay the published attack that signals programs outside the sandbox

Flatpak had a flaw that let a sandboxed app end programs outside its
sandbox by signalling its whole process group (CVE-2026-97029). SAM's
syscall filter allows signals, so what keeps such a signal in is the
group the app runs in. Two new tests run the attack from a real sandbox:

- started from the desktop's menu, the app's signal ends only the app
  and SAM's helper beside it, in a session of their own inside the
  sandbox;
- started from a terminal with its output on it, the app's signal can end
  its own sandbox, but never SAM or the shell that started it;
- in both cases SAM ends by itself, and its report of how the sandbox
  ended shows how far the signal went, which proves that the attack really
  ran.

The threat model names the attack in a row of its own. Nothing changes for
users; these are tests.
