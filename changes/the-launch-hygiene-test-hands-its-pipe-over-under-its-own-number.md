### The leak test always hands its pipe to SAM

- The test that checks that a descriptor SAM inherited never reaches the
  app places a pipe at number 7 before it starts SAM. When the pipe already
  had that number, the copy kept its close-on-exec mark, so SAM got nothing
  and the test checked nothing. The test now clears the mark in that case,
  and a new test places the pipe at 7 first to show that the child really
  gets it.
- A helper in SAM's own test tools that hands a pipe to a second test
  process at number 10 had the same gap and now clears the mark the same
  way.
- SAM's own behaviour does not change.
