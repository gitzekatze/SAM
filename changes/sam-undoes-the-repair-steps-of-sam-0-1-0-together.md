### SAM switches off the repair steps of SAM 0.1.0 together

- SAM 0.1.0 saved an applied repair step only by its name, with one copy
  of the settings from before the first step, so SAM cannot tell which
  change came from which step. For apps repaired with SAM 0.1.0,
  *Switch off all repair steps* (`sam-jail repair APP --undo`) now puts
  back that whole copy, also when newer steps were applied since. That
  includes changes made later, by newer steps and by you. Before, with a
  newer step listed, only the newer steps were taken back, and
  `--no-sandbox`, a switch, a folder or service, or compatibility mode
  from a SAM 0.1.0 step stayed on with no step listed.
- When the copy from before the first step is missing, switching off all
  steps puts SAM's recommended settings in place, with compatibility mode
  and `--no-sandbox` off, and says so. A step applied since no longer
  saves a new copy while a step of SAM 0.1.0 is listed: that copy held
  the old steps' changes and kept them on.
- Switching off repair steps, all of them or one step, now asks first
  when it turns on something rated *Think twice* or *Dangerous*, such as
  compatibility mode, the whole network switched off since, a folder
  taken out while the compatibility mode step was on, or `--no-sandbox`,
  and also when turning compatibility mode off afterwards would turn such
  a thing on beyond what it turns on now (the settings it keeps, or SAM's
  recommendation when it keeps none); on the command line, add
  `--yes`. The window shows what it turns on, and its yes covers only what
  it showed. Turning compatibility mode off with its own switch, and a
  failed start taking back a step on trial, do not ask. `sam-jail repair
  --expect` works only with `--undo` or `--undo-step` and is refused
  alone.
- A step of SAM 0.1.0 cannot be switched off alone; SAM says why and
  points to *Switch off all repair steps*. Newer steps are still
  switched off one by one, each taking back only what it changed.
- *Switch off all repair steps* stays on the app's page, and
  `sam-jail repair` keeps offering `--undo`, while any step is listed.
  Before, switching off the last newer step, or its failed trial, dropped
  the copy from before the first step, and both were gone while a step of
  SAM 0.1.0 was still on.
- A reset also takes off `--no-sandbox` that a step of SAM 0.1.0 added;
  one you had set before the first step stays.
- The page and `sam-jail repair --help` now say that switching off
  compatibility mode, also as a repair step, puts back all settings from
  before it.
