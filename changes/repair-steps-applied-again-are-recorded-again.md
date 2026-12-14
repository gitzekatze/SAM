### Each apply of a repair step that changes something is recorded and taken back when the step is switched off

- When a start fails twice for two different folders or desktop
  services and the same repair step is applied for each, SAM records
  every apply that changes something. Switching the step off, or
  *Switch off all repair steps*, takes all of them back.
- A folder or service a repair step added to a list, or a switch it
  set, does not come back when compatibility mode is turned off after
  SAM took the step back.
- When a start that worked had already kept such a step, and it was
  applied again and the next start still fails, SAM takes back only that
  second apply, without a note, and may offer the step again after the
  next failed start.
- The app's page shows such a step as one switch that names every
  folder or service it added.
