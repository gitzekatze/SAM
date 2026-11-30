### SAM's helper checks each granted place before the app starts

- Each extra writable folder and each file or folder you open with the app
  is checked inside the finished sandbox before the app runs: it must be
  exactly the file or folder SAM opened, reached without any link. A
  second program that swaps one of them, or a folder on its way, between
  SAM's look and the sandbox's start ends the start before the app runs;
  SAM names the place and asks you to try again. Such a try is not
  recorded as a failed start, and SAM offers nothing to repair: the app
  keeps the record of its last start that ran, with what it says about
  missing protection, and the app's page names the stopped try, its
  place and what SAM moved aside during it, until the next start.
- SAM's window answers how a start ended from what SAM recorded for that
  very start, not from the exit code alone: an app that ends with a code
  SAM uses for its own endings gets the usual offer to fix it.
- SAM's helper now comes for this check also when Landlock and the
  syscall filter are off. Without the helper, such a start stops and
  offers "Start anyway, this time", as for a missing protection layer.
- An extra writable folder that does not exist when the app starts is no
  longer bound, and the start notes it.
- A start may open many files with the app: SAM raises the number of
  files it may hold open itself, and the app keeps its own limit.
- The record of a start with places to check, and the sandbox check of
  such an app, say how many places were checked.
- Not covered: a place that a program outside the sandbox changes while
  the app runs; the places SAM still binds by their path alone (the home,
  the user folders, the extra read-only folders, fonts and themes, sockets,
  and the folders SAM pins, locks or covers); a swap on a filesystem whose
  inode numbers come from the path (mergerfs) or repeat across a server's
  filesystems (a CIFS share spanning several); and a flaw in Bubblewrap
  itself.
