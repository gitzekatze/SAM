### The website builds the test library, function map and contract map itself

- The website's test library, function map and contract map are now made
  by their generators while the website is built, instead of being copied
  from files in the repository. Each of the three pages says which commit
  it was built from and that commit's date, so its counts can be checked
  against the code they describe. The pages look as before apart from that
  line, and their addresses stay the same.
- A link to the website's own address that leads to no page now fails the
  website build, as a broken link between its pages already did. Before,
  every link starting with `https:` was skipped, so a mistyped link to a
  page of the website went unnoticed.
