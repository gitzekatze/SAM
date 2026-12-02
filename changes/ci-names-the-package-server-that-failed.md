### CI names the Ubuntu package server that failed, and waits out a short mirror fault

- When an Ubuntu package server fails, CI's package step fails right there,
  with a message that names the server, the file and the kind of failure: a
  list that does not match the server's own index (a mirror in the middle
  of a sync, or a stale cache), an error answer such as "503", a server
  that cannot be reached, or no answer in time. Before, the website check
  ran its package update and install as one line: a failed update skipped
  the install without a word, and the step failed later with "No module
  named 'markdown'".
- The package lists are tried up to four times: on x86, when GitHub's
  mirror failed, the next try goes to Ubuntu's main server at once;
  otherwise, and always on ARM, whose only server is ports.ubuntu.com, the
  same server is asked again after a wait that doubles from 1 minute, as
  long as the step's time allows. A slow but working server gets the time
  that is left. A list that fails is never skipped, so the tests never
  run against older packages than SAM's users have.
- The website is built and its links are checked once per run, in the
  lint job, on the same system that publishes it, instead of in each of
  the four test jobs.
- A package that only some Ubuntu releases have (KWin's virtual backend)
  is installed where it exists; an error while installing it now fails
  the step instead of being hidden.
