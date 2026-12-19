# Tests

Most tests run with `cargo test --workspace`; this folder holds the ones that
need more than that. [docs/testing.md](../docs/testing.md) explains every
kind of test and the manual checks, and the website's
[test library](https://gitzekatze.github.io/SAM/trust/tests.html) lists every
test with the promise it keeps.

| Folder | What it tests | How to run it |
|---|---|---|
| `gui/` | the window: every page opens cleanly (`smoke.sh`), and click-through tests through the accessibility interface (`*-atspi.sh`) | `tests/gui/session.sh OUT tests/gui/smoke.sh OUTDIR`, `tests/gui/flow-atspi.sh OUTDIR`; CI runs them |
| `real-apps/` | real AppImages through SAM's whole flow, in an invisible KWin session with a private D-Bus and a fake home | `WORK=… tests/real-apps/run.sh App.AppImage …` |
| `upgrade/` | data made by an older SAM still works with this one; from v0.1.0, whose app records this SAM no longer reads, they are left untouched and the apps are added again | `tests/upgrade/run.sh vX.Y.Z WORKDIR` |
| `shipped/` | the finished AppImage on fresh distributions, and mounted through FUSE on the runner (used by `scripts/test-shipped.sh`) | the release workflow runs `sh scripts/test-shipped.sh APPIMAGE IMAGE=EXPECT …`; it runs only on GitHub-hosted runners |
| `canary/` | the early warning: SAM's contracts and sandbox tests in a container of an upcoming distribution (used nightly by `.github/workflows/canary.yml`) | `docker run --privileged -v $PWD:/src:ro -v OUT:/out IMAGE sh /src/tests/canary/in-container.sh` |
| `appimages/` | a place for your own real AppImages (not committed) | |

The click-through window tests start their own hidden session
(`tests/gui/session.sh`); start `smoke.sh` through it. The real-app run and
the upgrade test run only in a container of its own or in an account
without a desktop session, and refuse to run anywhere else
([docs/testing.md](../docs/testing.md), "Where the test scripts run").
