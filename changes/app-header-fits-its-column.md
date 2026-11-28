### SAM's app page header always fits its column

- The header of an app's page chooses where its buttons go from the width
  it really has: side by side in a wide header, one above the other in a
  narrow one. It is now always as tall as the layout it shows, so there is
  no empty gap below it and Launch is never cut off.
- The buttons sit side by side only where the name and labels still fit
  beside them, whatever the language and the fonts.
- A label in the header that is wider than the whole column is cut short
  with "…" instead of making the header wider than the window.
