### "This computer only" works with the pasta of Ubuntu 26.04

- Ubuntu 26.04's pasta cannot offer an app's own ports automatically on
  this computer alone. Every app set to "This computer only" failed to
  start there. SAM now starts it, and offers only the app's ports you list
  in its settings (`network.app_ports`), on this computer only.
- SAM says so in the note it writes when such an app starts, and its
  diagnostics line for pasta says which kind of pasta is installed.
- Newer pasta versions work as before: SAM detects the app's ports by
  itself.
