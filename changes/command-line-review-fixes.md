### A reset to the recommendation asks first when it adds a risk

- After an update, SAM keeps an app's settings and only stores what the
  new version recommends. *Reset to Recommended* put that recommendation
  in place without a question. Now a reset that adds anything rated
  *Think twice* or *Dangerous* waits for a yes: the window asks first, and
  `sam-jail profile reset` refuses it without `--yes`. The window's reset
  covers only the recommendation it showed.
- Undoing the compatibility step after compatibility mode was turned off
  leaves the settings as they are, instead of putting the recommendation
  in place.
- "Show the fix" after a failed start, `sam-jail self-update` and *Check
  for SAM Updates* use SAM's own AppImage only, never another AppImage
  that started SAM's programs.
- `sam-jail cleanup --list` lists the unpacked copies that `cleanup` would
  remove, instead of saying it removed none.
- `sam-jail list` refuses a badge, risk or order it does not know and names
  the words that work. When no app matches the filters, it says so.
- The command-line help and the pages about the JSON interface and
  permissions say what the commands do: `group restore` reads `undo`, and
  every refusal code is listed.
