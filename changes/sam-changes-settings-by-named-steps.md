### SAM changes an app's settings step by step, so two changes made at once both stay

- A change of an app's settings now adds and takes away the items of a
  list one by one (granted folders, D-Bus names, the ports of local
  services the app may reach …), and sets or takes away the variables set
  inside the sandbox one by one. Two changes made at the same time, each
  granting another folder, now keep both folders, for example a folder
  granted on the app's page while `sam-jail set` grants another. Before, a
  list counted as one setting: the later change dropped the other folder,
  or, from the window, was refused as changed meanwhile.
- Raw Bubblewrap arguments, whose order matters, the app's own ports,
  where an empty list means that SAM detects them, and the app's launch
  arguments stay one setting each: the later change sets the whole list.
  So two changes that each take out another of the app's ports never leave
  the list empty, which would let SAM detect the ports, a choice neither
  change made.
- Settings you adjust in the preview when you add an app win over SAM's
  full recommendation also inside a list: an item you added or took away
  stays as you left it, and what the full recommendation adds to the same
  list is kept.
- Hiding an app's unsandboxed menu entries keeps an entry that another SAM
  process hid at the same time in the app's list, so putting the entries
  back restores it too. When one entry cannot be put back, the entries put
  back before it leave the list, and the next try puts back only the rest.
