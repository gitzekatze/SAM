### The release test confirms its test app's settings as a new user does

- The test of the finished AppImage on fresh systems now checks that SAM
  refuses to start an app added on the command line until its settings
  are confirmed, and says why.
- It then confirms the settings with `sam-jail review APP --seen
  FINGERPRINT`, using the fingerprint `sam-jail info` showed, as SAM's
  window does, before it starts the app and runs the sandbox check.
- The test fails, and never skips the confirmation, when SAM names no
  fingerprint or does not accept the confirmation.
- The test refuses to run anywhere but in a container, before it installs
  anything or creates its test user, because it starts SAM as root.
