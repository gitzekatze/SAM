### SAM's helper checks each granted place before the app starts

- Each extra writable folder and each file or folder you open with the app
  is checked inside the finished sandbox before the app runs: it must be
  exactly the file or folder SAM opened, reached without any link. A
  second program that swaps one of them, or a folder on its way, between
  SAM's look and the sandbox's start ends the start before the app runs;
  SAM names the place and asks you to try again.
- SAM's helper now comes for this check also when Landlock and the
  syscall filter are off. Without the helper, such a start stops and
  offers "Start anyway, this time", as for a missing protection layer.
- An extra writable folder that does not exist when the app starts is no
  longer bound, and the start notes it.
- The record of a start and the sandbox check say how many places were
  checked.
- Not covered: a place changed by a program outside the sandbox while the
  app runs, and the other places SAM binds (the home, the user folders,
  the extra read-only folders, fonts and themes, sockets) are not checked
  yet.
