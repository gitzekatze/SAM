### Signing an AppImage reports a GnuPG that ends early

- `sam-jail dev sign-appimage` hands GnuPG what it signs on its standard
  input. When GnuPG had already ended before it read it (because it could
  not use the key, for example), `sam-jail` ended at once, without a
  message. SAM now
  reports "GnuPG ended before it read what to sign", and GnuPG's own
  message above it says why.
