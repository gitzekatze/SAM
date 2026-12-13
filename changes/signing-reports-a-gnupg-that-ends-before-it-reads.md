### Signing an AppImage reports a GnuPG that ends early

- `sam-jail dev sign-appimage` hands GnuPG what it signs on its standard
  input, right after GnuPG starts. That almost always happens before
  GnuPG can end: when it could not use the key, SAM reported "signature
  missing or too large". In a rare race, mostly under load, the hand-over
  came only after GnuPG had ended, and `sam-jail` then ended at once,
  without a message. SAM now reports "GnuPG ended before it read what to
  sign" in that case, and GnuPG's own message above it says why.
