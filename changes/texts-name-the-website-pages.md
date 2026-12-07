### SAM's texts name the website's contracts page

- `sam-jail doctor --contracts` explains in its help text that the
  contracts are listed on SAM's website, at the address of the contracts
  page, instead of naming the file `docs/contracts.md`, which the
  repository no longer keeps.
- The contracts section of a bug report (`sam-jail report`) names the same
  website page in its heading.
- Comments in SAM's Rust code outside the protected test files name the
  files the pages are made from, `docs/functions.toml` and
  `docs/contracts.toml`. The comments in the protected test files follow in
  a separate change, which needs the owner's approval, and the comment in
  the CI workflow follows with the change to CI.
