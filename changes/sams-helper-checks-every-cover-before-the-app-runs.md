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
- The arguments SAM gives Bubblewrap are the same as before. Room service
  builds no room in a start where the last mount at such a place is not
  that cover.
- A credential file SAM hides is no empty file for the app: the app still
  sees a file of that name, but opening it gives "Permission denied", as
  for a file it may not read. The texts now say so.
- Not covered: a cover where SAM cannot tell what the sandbox shows at the
  folder holding the hidden place (below a bind SAM does not check, or
  below a mount your own raw Bubblewrap arguments make), which is put there
  as before, unchecked; the empty folders SAM makes for its own places
  (`/tmp`, `/var/tmp`, the runtime folder, `/dev/shm`, the home of an app
  without a home kept between starts, the folder of the devices SAM
  watches), which hide nothing of yours; a folder swapped for another real
  folder in the few milliseconds between SAM's decision where to hide a
  place and SAM taking that folder; and a cover that a program outside
  every sandbox moves while the app runs.
