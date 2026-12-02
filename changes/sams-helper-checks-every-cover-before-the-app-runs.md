### SAM's helper checks every cover SAM puts over a place before the app runs

- SAM hides places with covers: an empty folder over its own folders and
  over the key folders, and `/dev/null` over the other credential stores
  and over the theme files' private parts. SAM's helper now checks each of
  them inside the finished sandbox, before the app runs, as it checks the
  places SAM binds: the folder that holds the hidden place must be the
  folder SAM found there, reached without any link, and the hidden place
  in it must be the cover SAM put there (an empty folder on a tmpfs, or
  `/dev/null`).
- A second program that swaps the folder holding a hidden place for a link
  or for another folder after SAM's look and before the sandbox is built
  would have moved the cover elsewhere and left the key folder, the
  password file or SAM's own folder visible. Such a start now ends before
  the app runs; SAM names the place and offers only to try again.
- A key folder or a credential file kept as a link is still hidden where
  the link leads, and a home kept behind a link (`/home/u` a link to
  `/data/u`, or Fedora Atomic's `/home` a link to `/var/home`) works as
  before.
- Where the folder holding a hidden place lies in the app's own home kept
  between starts and is not there yet (on the app's first start, say),
  SAM now makes it itself, where Bubblewrap made it before, and checks it
  like any other, so a running copy of the app cannot swap it unseen.
- The arguments SAM gives Bubblewrap are the same as before. Room service
  builds no room in a start where the last mount at such a place is not
  that cover.
- A credential file SAM hides is no empty file for the app: the app still
  sees a file of that name, but opening it gives "Permission denied", as
  for a file it may not read. The texts now say so.
- Not covered: a cover where SAM cannot tell what the sandbox shows at the
  folder holding the hidden place (below a bind SAM does not check, or
  below a mount your own raw Bubblewrap arguments make), which is put there
  as before, unchecked; the empty folders SAM makes for the sandbox's own
  places (`/tmp`, `/var/tmp`, the runtime folder, `/dev/shm`, the home of
  an app without a home kept between starts, the folder of the devices SAM
  watches), which lie in folders the sandbox makes itself, out of reach of
  programs outside it; the folder holding a hidden place, or a folder on
  its way, swapped for another real folder while SAM works out the rest of
  the start, after it decided where to hide the place, which SAM then
  takes as it is, so the hidden place stays visible at the name it was
  moved to; a hidden place renamed within its own folder, with a new file
  or folder put at its name, before the mount, which the app then sees at
  its new name; the covers in a room, which come along by their path as
  before, with no check of the folder holding each; and a cover that a
  program outside every sandbox moves while the app runs.
