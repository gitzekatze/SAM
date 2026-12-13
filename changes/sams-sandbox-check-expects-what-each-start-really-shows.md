### SAM's sandbox check expects what each start really shows

- The sandbox check now takes what it expects of the home, each user
  folder and each extra folder from the same plan the start builds the
  sandbox from, following links as the app would. It never expects more
  than the settings allow at a place, and it keeps rules of its own:
  key folders, credential stores and SAM's own folders hidden, start
  places at most read-only, and the home at most read-only where a start
  place or a folder named like SAM's leads to it.
- Before, the check worked out its expectations on its own and failed
  correct sandboxes in uncommon layouts: a read-only extra folder inside
  the writable home, a user folder that is a link SAM refuses, a user
  folder set to a system folder, and a user folder inside a read-only
  extra folder. It now also fails a sandbox that shows a read-only extra
  folder inside the writable home writable, which it missed before.
- Each app is checked again once, because what the check expects
  changed. An app with a folder inside a credential store listed as an
  extra folder without the whole home (`~/.mozilla/firefox`) now fails its
  check: the sandbox shows that folder, which SAM's rule for credential
  stores does not allow, and with *Check before each start* such an app
  does not start until SAM hides such folders.
- The security page says what the check proves: that the sandbox matches
  the start's plan within the settings and SAM's own rules. It also says
  what it does not prove: which of several grants wins, whether the start
  leaves out a folder the settings grant, and whether the refusal rules
  the start and the check share are right. An independent model
  double-checks the start's decisions in SAM's test suite. Until a
  following change, the short promise of the sandbox check in the list
  of SAM's functions still says that it checks every setting.
