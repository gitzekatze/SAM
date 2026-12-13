### Switching off repair steps takes back each step and asks first

- SAM no longer keeps a copy of the settings from before the first repair
  step. *Switch off all repair steps* (`sam-jail repair APP --undo`)
  takes back every step, newest first, each taking back only what it
  changed. Switching off compatibility mode, also as a repair step, puts
  back all settings from before it; the page and `sam-jail repair --help`
  say so.
- Switching off repair steps, all of them or one step, asks first when it
  turns on something rated *Think twice* or *Dangerous*, such as
  compatibility mode, the whole network switched off since, a folder taken
  out while the compatibility mode step was on, or `--no-sandbox`. It also
  asks when turning compatibility mode off afterwards would turn such a
  thing on beyond what it turns on now (the settings it keeps, or SAM's
  recommendation when it keeps none). On the command line, add `--yes`.
- The window shows what switching off turns on, and its yes covers only
  what it showed. Turning compatibility mode off with its own switch, and
  a failed start taking back a step on trial, do not ask.
  `sam-jail repair --expect` works only with `--undo` or `--undo-step` and
  is refused alone.
- *Switch off all repair steps* is offered on the app's page, and
  `sam-jail repair` offers `--undo`, while a step is listed with its
  record. The JSON of `sam-jail repair` no longer has a `note` field.
