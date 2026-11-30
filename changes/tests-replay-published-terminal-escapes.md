### A test now replays the published attack that types into the shell from a sandbox

Bubblewrap, Flatpak and Firejail each had a flaw that let a sandboxed app
type a command into the shell that started it (CVE-2017-5226,
GHSA-7gfv-rvfx-h87x, CVE-2016-9016). SAM promises that this does not
depend on the syscall filter, which a repair step can turn off. Until now
that promise was tested only with the filter on, or without a sandbox. A
new test turns the filter off and runs the attack from a real sandbox,
started from a terminal in the two ways a person starts an app there:

- with its output on the terminal, the app has SAM's terminal, never the
  person's, so what it types reaches only itself;
- with its output going to a file, the app has no terminal at all;
- in both cases nothing the app typed waits in the person's input, where
  the shell would read it next.

The test also says whether the kernel it runs on still lets programs type
into their own terminal, and checks the expected result for either case.
Nothing changes for users; these are tests.
