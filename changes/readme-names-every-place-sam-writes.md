### The README names every place SAM writes, and each measured number its run

- The README said SAM writes nowhere outside its own folders. That was not
  true, and it now lists the other places: the empty start places it
  creates in your home so it can show them read-only (and the empty files
  for missing names of its own programs), what it moves aside from them,
  the new AppImage and the kept old one of an update, its own icon and
  hidden menu entry when it runs without a system-wide installation, what
  you ask it for, and short-lived files in `/tmp`.
- The real-app and mutation-testing numbers in the README, on the trust
  page and on the development dashboard now name the day and the commit
  they were measured on, taken from the report itself. A report that names
  no commit stops the number check, so a new report cannot slip in
  undated. The dashboard also names the commit it was generated from.
- The release checklist and the testing page now ask for the full test set
  of 240 real AppImages before each release, not 120.
