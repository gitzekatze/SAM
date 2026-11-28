### SAM's app page header always fits its column

- The header of an app's page chooses where its buttons go from the width
  it really has: side by side in a wide header, one above the other in a
  narrow one. It is now always as tall as the layout it shows, so there is
  no empty gap below it and Launch is never cut off.
- The buttons sit side by side only where every label of the header
  still fits whole beside them, whatever the language, the fonts and the
  text size; otherwise they stack.
- A label is cut short with "…" only when it is wider than the room the
  header has for it even with the buttons one above the other, instead of
  making the header wider than the window.
