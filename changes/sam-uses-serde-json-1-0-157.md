### SAM builds with serde_json 1.0.157, which fixes two advisories

- SAM reads and writes its JSON with the serde_json library. Version
  1.0.154, which SAM used, has two published advisories: RUSTSEC-2026-0649
  (a raw JSON value read from a map skips the check that it is valid JSON)
  and RUSTSEC-2026-0650 (some crafted input can use up the stack while it
  is parsed). Version 1.0.157 fixes both.
- SAM's dependency check refuses a build with a known advisory, so every
  change stayed blocked until this update.
