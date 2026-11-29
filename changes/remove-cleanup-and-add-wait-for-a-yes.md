### Removing an app's data and adding an app with riskier settings wait for a yes

- `sam-jail remove APP` now only lists what it would remove, among it the
  app's private home and its size, until you add `--yes`. With
  `--keep-data` it removes the sandbox as before and keeps the private
  data.
- `sam-jail cleanup --data` now only lists the data that removed sandboxes
  left behind until you add `--yes`.
- `sam-jail add` with settings or a preset handed in (`--permissions-stdin`,
  `--preset`) that add anything rated *Think twice* or *Dangerous* to SAM's
  recommendation refuses them until you add `--yes`, before anything is
  unpacked. An unknown preset is refused before anything is unpacked too.
- SAM's window passes `--yes` only after its own questions.
- The JSON interface level is now 3: `remove` and `cleanup --data` answer
  `done: false` when they only listed.
