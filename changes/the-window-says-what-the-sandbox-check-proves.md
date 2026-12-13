### The window and the help say what the sandbox check proves

- The window no longer says that the sandbox check (*Test*) confirms that
  every setting applies. The check confirms from inside that the sandbox
  shows your home and folders as SAM decided for this start, never more
  than your settings and SAM's own rules allow, and that the network,
  display, sound, device, D-Bus, socket, environment and protection-layer
  settings apply. The *Test* button, the app page's *Test* section, its
  badge and the setting *Check the sandbox before each start* now say that.
- The help and man page of `sam-jail verify`, the software-store
  description, the user guide's *Test* section and its overview table, and
  the page on using SAM say the same, instead of "exactly what its settings
  say", "every setting" or "everything applies".
- A passed check is titled "All 20 checks passed" (with the real number)
  instead of "All 20 settings apply", because the number counts the checks
  the test ran.
