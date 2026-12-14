### Raw Bubblewrap arguments are no longer supported

- The setting *Raw Bubblewrap arguments* (`advanced.extra_bwrap_args`) is
  gone: it passed any words straight to Bubblewrap, so a single argument
  could undo the sandbox. Its rating, its question, its check before the
  start, its warning and its row in the window go with it.
- Settings can still get such arguments: from a preset that has them
  (written for SAM 0.1.0 or before they were removed), from a permission
  set handed in with them (`profile set`, `profile change`,
  `add --permissions-stdin`, `preset put`, also as JSON in SAM 0.1.0's
  names), or from an app record changed by hand. They never start without
  them in silence: the start, the sandbox check and `sam-jail command`
  stop before the app or Bubblewrap runs (code `raw-arguments-removed`)
  and name the setting. The check of settings before an app is added
  (`sam-jail verify PATH --permissions-stdin`, also the window's Test
  there) stops the same way and says how to leave them out.
- The app's page shows the same text, with a *Remove raw arguments*
  button. On the command line,
  `sam-jail set <app> advanced.extra_bwrap_args '[]'` removes them; `set`
  and `group set` take no other value for it, under either name.
