### Raw Bubblewrap arguments are no longer supported

- The setting *Raw Bubblewrap arguments* (`advanced.extra_bwrap_args`) is
  gone: it passed any words straight to Bubblewrap, so a single argument
  could undo the sandbox. Its rating, its question, its check before the
  start, its warning and its row in the window go with it.
- Settings that still have such arguments, from an older SAM, a preset of
  SAM 0.1.0 or a file changed by hand, never start without them in
  silence: the start, the sandbox check and `sam-jail command` stop before
  anything runs (code `raw-arguments-removed`) and name the setting.
- The app's page shows the same text, with a *Remove raw arguments*
  button. On the command line,
  `sam-jail set <app> advanced.extra_bwrap_args '[]'` removes them; `set`
  takes no other value for it.
