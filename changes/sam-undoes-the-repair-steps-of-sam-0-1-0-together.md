### SAM switches off the repair steps of SAM 0.1.0 together

- SAM 0.1.0 saved an applied repair step only by its name, with one copy
  of the settings from before the first step, so SAM cannot tell which
  change came from which step. For apps repaired with SAM 0.1.0,
  *Switch off all repair steps* (`sam-jail repair APP --undo`) now puts
  back that whole copy, also when newer steps were applied since. That
  includes changes made later, by newer steps and by you, for example
  compatibility mode switched off since. Before, with a newer step
  listed, only the newer steps were taken back, and `--no-sandbox`, a
  switch, a folder or service, or compatibility mode from a SAM 0.1.0
  step stayed on with no step listed.
- A step of SAM 0.1.0 cannot be switched off alone; SAM says why and
  points to *Switch off all repair steps*. Newer steps are still
  switched off one by one, and a setting you changed yourself after them
  stays.
- *Switch off all repair steps* stays on the app's page, and
  `sam-jail repair` keeps offering `--undo`, while any step is listed.
  Before, switching off the last newer step, or its failed trial, dropped
  the copy from before the first step, and both were gone while a step of
  SAM 0.1.0 was still on.
- A reset also takes off `--no-sandbox` that a step of SAM 0.1.0 added;
  one you had set before the first step stays.
- When the copy from before the first step is missing, switching off all
  steps puts SAM's recommended settings in place, with compatibility mode
  and `--no-sandbox` off, and says so. If the recommendation would add
  something rated *Think twice* or *Dangerous*, SAM changes nothing and
  asks you to reset the app instead, which asks first.
