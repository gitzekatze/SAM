### The test library, function map and contract map live on the website only

- These three long pages were kept in the repository as generated copies,
  and two changes that were each fine could combine into one that failed,
  because both had rewritten the same copies. The website now builds them
  from the code with every change, and the copies are gone. Every link to
  them in the README and the documents leads to the website page, and the
  website build refuses a link that would lead nowhere on GitHub.
- The README and the trust page no longer state how many tests and
  functions SAM has: those numbers change with almost every change. They
  say that every function has a test, a scripted check or a stated gap,
  which CI enforces, and link to the website's pages, which show the counts
  with the commit they were counted on.
- The checks that every test belongs to a function and that every outside
  program, path or variable SAM uses is covered by a contract stay as they
  were. `make test-library` now runs these two checks, and the generators
  write their page to `target/generated/` for a look on your own computer.
