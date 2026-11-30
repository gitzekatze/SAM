### SAM's tests re-run two published escapes through the D-Bus filter

- Older versions of the D-Bus filter that SAM uses (xdg-dbus-proxy) let an
  app hear signals beyond its rules (CVE-2026-93676) and overhear calls
  between other programs (CVE-2026-34080). A new test re-runs both attacks
  from a real sandbox against the filter SAM brings itself.
- The app first calls the notification service it is allowed to use, then
  listens for a signal of the clipboard history held by the same program,
  for the notification signal on another path, for a signal of the
  keyring, and for a call between two other programs, through four
  spellings of an eavesdrop request and as a bus monitor. It must get none
  of them.
- Two allowed signals must still reach the app, and a program outside the
  sandbox must be able to overhear the call, so a broken setup or a bus
  that refuses eavesdropping cannot make the test pass.
