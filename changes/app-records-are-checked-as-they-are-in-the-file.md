### SAM checks an app record as it is in its file

- SAM now compares an app record's checksum with the record exactly as it
  is in its file. A key this SAM does not know, added to a record by hand,
  or a field taken out of it by hand while it held its default value, now
  marks the app as changed outside SAM, so it does not start until you
  confirm its settings. Before, SAM missed both.
- A record that a newer SAM saved in the same record format, with a field
  this SAM does not know, no longer counts as changed outside SAM; saving
  it here still drops that field.
