### SAM's closing test no longer fails at random on busy machines

- The test that closing an app leaves a launch started meanwhile alone
  failed at random under load. Its stand-in for the earlier launch held the
  launch's lock from its first moment, before its shell had set the trap
  that lets it quit by itself, so a close that came very early ended it at
  once. For starts from the menu or a terminal (sam-jail-run, sam-jail
  run), SAM's launcher sets its handler before it takes the lock. The
  test now closes the app only once the stand-in says its trap is set, and
  a failure names how the earlier launch ended.
- Nothing changes for people using SAM.
