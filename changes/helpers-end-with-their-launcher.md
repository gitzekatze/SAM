### SAM ends an app's helpers itself when its launcher is killed

- When SAM's launcher is killed or crashes, SAM now ends the helpers of
  that start itself: pasta ("This computer only") or Bubblewrap, the
  D-Bus filter and the sound relay. A small process of the launcher holds
  a handle on each of them and ends them once the launcher is gone; it
  never hits another process that later gets the same process number.
- Before, these helpers relied only on a signal the kernel sends when the
  launcher dies. On Fedora 45 and Ubuntu 26.04, pasta did not end with a
  killed launcher although SAM had asked for that signal, and an app with
  "This computer only" kept running. On Fedora 45, SELinux also stopped
  the signal that ends the sandbox when pasta dies, so SAM now ends
  pasta's own child, the sandbox, itself as well.
- A normal end of an app is unchanged: SAM still ends its helpers in the
  same order, and the app still gets its time to save.
