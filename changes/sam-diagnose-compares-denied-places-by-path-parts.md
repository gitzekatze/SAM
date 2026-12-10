### A diagnose run keeps sensitive system files denied however the app writes their path

- The diagnose run now judges each place an app tried to reach as Linux
  reads the path, without doubled `/` and `.` parts. Before, `/etc//shadow`
  or `/etc/./shadow` in the app's trace got a suggestion to allow it
  instead of staying denied, and `/etc/` or `/etc/.` was offered as the
  whole of `/etc`. A suggestion was never applied without asking, and
  `/etc/shadow` is readable only by root.
