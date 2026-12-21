### Every run of the whole test suite installs one package list

- CI's test job and the weekly fuzz run now install SAM's test packages
  from one shared list, so a package one of them needs cannot be missing
  in another.
