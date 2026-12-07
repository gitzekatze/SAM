# Trust SAM

SAM protects you from programs you download, so it should not ask for blind
trust. This section publishes what anyone needs to judge it: how the sandbox
works, what it cannot do, and the tests that check every promise, with their
results.

- **[Dashboard](../DEVELOPMENT.md):** whether SAM is healthy right now, what
  the tests prove area by area, and how the results changed over time.
- **[Security](security.md):** what the sandbox shows and hides, layer by
  layer, and how it is built.
- **[Threat model](threat-model.md):** who SAM protects you from, and just as
  clearly, what it does not.
- **[Functions and their tests](https://gitzekatze.github.io/SAM/trust/functions.html):** every
  function SAM promises, each with its tests, its scripted checks or the
  stated reason it has no test yet, listed as of the commit the website
  was built from.
- **[Test library](https://gitzekatze.github.io/SAM/trust/tests.html):** every test and the promise
  it keeps, built from the code after every change to `main`; if a website
  build fails, the earlier page stays up with its older commit.
- **[Real AppImages](reports/real-apps-2026-11-20.md):** how each of the <!-- fact:apps_total -->240<!-- /fact --> test AppImages did in its sandbox
  (run of <!-- fact:apps_date -->2026-11-20<!-- /fact --> on commit <!-- fact:apps_commit -->707cdd3<!-- /fact -->).
- **[Mutation testing](reports/mutants-2026-11-20.md):** <!-- fact:mutants_tested -->1,364<!-- /fact -->
  deliberate mistakes put into the code changed since the security audit, to
  see whether the tests notice them
  (run of <!-- fact:mutants_date -->2026-11-20<!-- /fact --> on commit <!-- fact:mutants_commit -->707cdd3<!-- /fact -->).
- **[Fuzz testing](reports/fuzz-2026-11-20.md):** the long run before the
  release: damaged AppImages, programs and menu files, hundreds of thousands
  of times, without a crash.
- **[Security review](reports/security-review-2026-11-10.md):** the review
  that checked every security promise against a test.
- **[How SAM is tested](testing.md):** the kinds of tests, what each one
  proves, and how to run them yourself.
- **[Architecture](architecture.md):** SAM's parts, how they work together,
  and where the trust boundary runs.
- **[Reports](reports/README.md):** every report the checks have written,
  newest first, so each claim can be checked against where it came from.
- **[Licenses](../THIRD-PARTY-LICENSES.md):** the parts SAM is built from and
  their licenses.

## How to check SAM yourself

- **Read the promises and their attacks.** The [threat model](threat-model.md)
  lists each threat with what stops it and the test that proves it. The
  promises on the [security page](security.md) are attacked by tests, most
  of them from inside a real sandbox; the [test library](https://gitzekatze.github.io/SAM/trust/tests.html)
  links each test to its code, so you can see which test checks what and
  how.
- **Watch the tests run.** The tests run on every code change on GitHub, on
  Ubuntu 24.04 and 26.04 (x86-64 and ARM) and Fedora, and the results are
  public in the repository's
  [Actions](https://github.com/gitzekatze/SAM/actions) tab.
- **Check a download.** Releases are signed, and
  [SECURITY.md](../SECURITY.md#checking-a-download) shows how to check one.
- **See how SAM keeps up with Linux.** Linux keeps changing under SAM. Every
  assumption SAM makes about it is a [contract](https://gitzekatze.github.io/SAM/maintain/contracts.html) with a test, and
  every night SAM is built and tested on the distributions that come next, so
  a change is noticed before it reaches you.
- **Report a way out.** If you find a way out of the sandbox, report it
  privately through
  [GitHub's security tab](https://github.com/gitzekatze/SAM/security/advisories/new).

## How SAM is made

SAM is a one-person project, built with Claude, Anthropic's AI model, as a
coding assistant. The [README](../README.md#how-sam-is-made) explains who
decides what, and why every change needs passing tests. No one outside the
project has reviewed SAM yet; an outside security review is planned before
the first public beta.
