### A repair step applied again for another folder or service is undone too

- When a start failed twice for two different folders or desktop
  services and the same repair step was applied for each, SAM recorded
  only the first. Switching the step off or *Switch off all repair
  steps* then took back the first folder, and the second stayed
  writable with no step left to switch it off. SAM now records every
  apply that changes something and takes all of them back.
- A folder or service a repair step added to a list, or a switch it
  set, no longer comes back when compatibility mode is turned off after
  SAM took the step back.
- When a start that worked had already kept such a step, and it was
  applied again and the next start still fails, SAM takes back only that
  second apply, without a note, and may offer the step again after the
  next failed start.
- The app's page shows such a step as one switch that names every
  folder or service it added.
- A step listed by a record saved by SAM 0.1.0 is handled as before.
