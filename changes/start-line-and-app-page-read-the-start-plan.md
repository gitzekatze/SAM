### A terminal app's start line and the app page take their answers from the start's plan

- With the whole home allowed, a terminal app's start line said that the
  app saw "your home folder and its private home", although such an app
  has no private home. The line now names your whole home folder and
  whether the app can change it or only read it, as the start shows it:
  also read-only where SAM locks a writable home because a protected
  place such as `~/.config/sam` is a link to the home. Where "your files"
  or a user folder in the home is shown at another access than the home
  (read and write in a read-only home, or read-only in a writable one),
  the line names it with its own access; in a home SAM locks read-only,
  a user folder in it is read-only too, and the line says so. Two user
  folders set to one place are named once: before, the line named such a
  place twice ("~/Media, ~/Media"), also without the whole home. Apart
  from that, without the whole home the line is unchanged.
- The app page, `sam-jail info` and `sam-jail set` now name every
  granted user folder that a start does not show, with the words of the
  launch note, also one set to a system folder (`XDG_DOCUMENTS_DIR=/etc`),
  to the home, to a protected place or inside SAM's own folders. Before,
  the page named only a folder refused for listening programs or for a
  link, so a refused Documents looked shown.
- The app page now names an extra read-only folder inside SAM's own
  folders as not shown, as the security page promises and as it already
  did for a writable one: the sandbox binds such a folder and then covers
  SAM's folder with an empty one, so the app sees nothing there.
- The app page no longer says that the app sees a place read-only where
  user folders set to it at different access lie inside SAM's own
  folders: the start does not show that place, and the page names those
  folders as not shown instead.
- The page takes these answers from the start's own plan, decided for the
  settings it shows as a preview decides it, which makes and holds
  nothing. It knows no file named on the command line and no folder SAM
  binds only for a diagnostic run, so the launch log can still name a
  little more.
