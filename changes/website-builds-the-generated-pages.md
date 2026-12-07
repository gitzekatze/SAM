### The website builds the test library, function map and contract map itself

- The website's test library, function map and contract map are now made
  by their generators while the website is built, instead of being copied
  from files in the repository. Each of the three pages says which commit
  it was built from and that commit's date, and what on the page belongs
  to that commit; the function map's test results still come from the
  newest version report, as the page says. Each page's footer now names
  its generator instead of the source file, and the line on the test
  library and the contract map that names their generator now says they
  are made each time the website is built. Their addresses stay the same.
- A link to the website's own address that leads to no page now fails the
  website build, as a broken link between its pages already did. Before,
  every link starting with `https:` was skipped, so a mistyped link to a
  page of the website went unnoticed.
- A link to a folder now counts only when the folder has an index page,
  as GitHub Pages serves it; a link that ends in a slash must lead to such
  an index page, not to a file; and a link that leads out of the website's
  folder counts as broken. Before, any existing folder or file on the
  build machine passed.
