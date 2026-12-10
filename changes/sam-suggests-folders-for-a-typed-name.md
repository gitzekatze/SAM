### SAM suggests matching folders when you type a folder's name

- In the extra-folder fields of an app's permissions page, typing part
  of a folder's name, without a leading `/` or `~`, now lists matching
  folders under the field, from your home and from where drives are
  mounted (`/run/media`, `/media`, `/mnt`). Picking one fills in its full
  path; you add it with *Add* or Enter, as before.
- SAM looks two levels deep, leaves out hidden folders, its own and the
  password and key stores, lists a link by its own name without looking
  into it, and shows at most 20 folders, the nearest first. A name that
  could pass for another (a hidden character, a space at its start or
  end) is not listed. The list never makes the window wait for a slow
  drive, and while you type it keeps only the folders that still match.
- A picked folder is checked like a typed one. A name added without
  picking is still refused, with the hint to write the full path; the
  command line and settings files are unchanged.
- SAM reads only the folders' names, shows them only to you and keeps
  none of them.
