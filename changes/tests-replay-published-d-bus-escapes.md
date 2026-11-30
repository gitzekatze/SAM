### SAM's tests re-run two published escapes through the D-Bus filter

- Older versions of the D-Bus filter that SAM uses (xdg-dbus-proxy) let an
  app hear signals beyond its rules (CVE-2026-93676) and overhear calls
  between other programs (CVE-2026-34080). A new test re-runs both attacks
  from a real sandbox against the filter SAM brings itself. SAM's default
  rules limit signals by their path only, so the test checks the path part
  of the first escape.
- The app first calls the notification service it is allowed to use, then
  listens for a signal of the clipboard history held by the same program,
  for the notification signal on another path, for a signal of the
  keyring, and for a call between two other programs. It tries to
  overhear that call through three spellings of an eavesdrop request that
  the bus itself accepts, the one the advisory names among them, and as a
  bus monitor. It must get none of these messages, and the filter must
  refuse every attempt. A fourth spelling, which the bus itself refuses,
  is tried as well but counts as no proof.
- Two allowed signals must still reach the app, and a program outside the
  sandbox must overhear the call with each of the three spellings and as a
  monitor, so a broken setup or a bus that refuses one way of overhearing
  cannot make the test pass.
