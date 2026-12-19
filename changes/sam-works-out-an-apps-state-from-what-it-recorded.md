### SAM works out an app's state from what it recorded

- An app's state (Ready, Stale, Broken, Unsafe or Missing) is no longer
  stored in its record. SAM works it out each time from what the record
  holds: whether the change check found the AppImage file gone, whether the
  last unpacking failed, whether the file last seen is the one SAM unpacked,
  and whether SAM's analysis found the app unsafe to sandbox.
- A start that ends no longer turns an app *Ready* again when the change
  check found its AppImage changed or gone while the app ran. Before, the
  start wrote back the state it had read when it began.
- Four badges are truer than before:
  - an app whose first unpacking failed and whose AppImage file then
    changed shows *Broken* instead of *Changed*: it still cannot start, and
    its page still names why the unpacking failed;
  - an app whose *Unpack Again* failed and whose file then changes stays
    *Broken* instead of *Changed*;
  - if the file of such an app goes missing and comes back unchanged, the
    app stays *Broken* instead of *Ready*, until a start that runs or an
    unpacking that works;
  - an app SAM's analysis found unsafe to sandbox shows *Unsafe*, also when
    its last start failed in the sandbox setup.
- An app whose AppImage file the change check found back with only its
  details changed (its time, for example) shows *Ready* at once, no longer
  *Changed* until the next change check.
- When a file swapped by something else is swapped back, the change check
  now notes that it is back. An app page left open over that asks once to
  be looked at again before it confirms the app.
- A re-analysis of an app no longer turns an app whose file changed, is
  gone or failed to unpack *Ready*.
- `sam-jail info --json`: the app's record no longer holds `state`; the app
  summary beside it still has it. The record now has `source_missing`
  (`true` when the change check found no file where the AppImage was) and
  `unpack_failed` (`true` when the last unpacking failed), each left out
  while it does not hold.
- The change check no longer replaces an app's last error with "AppImage
  changed: …".
- App records get a format number of their own, now 3; the settings file
  and presets keep theirs. SAM reads the app records of format 2, which the
  versions after SAM 0.1.0 wrote, keeps each one's original once beside it
  (`<id>.json.format2.bak`) and saves it in format 3 the next time it saves
  it; every app keeps its badge, except for the truer ones above. A format-2
  record changed outside SAM, or one whose format number was lowered by
  hand, asks to be looked at first, as every record does.
