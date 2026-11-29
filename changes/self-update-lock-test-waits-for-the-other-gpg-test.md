### SAM's self-update tests no longer fail at random on slow machines

- The test that a second update of SAM is refused while one runs failed at random on a slow ARM runner. A program another test of the same file started at that moment still held a copy of the update lock until it had fully started, so SAM refused the follow-up update as "already updating". The tests of that file now run one at a time.
- Nothing changes for people using SAM.
