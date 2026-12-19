### SAM changes an app's settings step by step, so two changes made at once both stay

- A change of an app's settings now adds and takes away the items of a
  list one by one (granted folders, D-Bus names, ports …), and sets or
  takes away the variables set inside the sandbox one by one. Two changes
  made at the same time, for example from two SAM windows, each granting
  another folder, now keep both folders. Before, a list counted as one
  setting, and the later change dropped the folder the earlier one had
  granted.
- Raw Bubblewrap arguments, whose order matters, and the app's launch
  arguments stay one setting each: the later change sets the whole list.
- Settings you adjust in the preview when you add an app win over SAM's
  full recommendation also inside a list: an item you added or took away
  stays as you left it, and what the full recommendation adds to the same
  list is kept.
- Hiding an app's unsandboxed menu entries keeps an entry that another SAM
  process hid at the same time in the app's list, so putting the entries
  back restores it too. When one entry cannot be put back, the entries put
  back before it leave the list, and the next try puts back only the rest.
