# Reports

Every report SAM's checks have written, newest first: the version reports
(tests, line coverage, timings and dependencies of one state of SAM, made
with `make report`), the mutation runs, the runs of real AppImages, the
security review and the privacy check. The pages under Trust SAM always
show the newest report of each kind; here are all of them, so anyone can
see how SAM changed and check a claim against the report it came from.

A report of real AppImages or of mutation testing names the commit it
measured as "`main` at <commit>", and names an earlier run's commit another
way (for example "made on 05b5875"). `scripts/facts.py` quotes each number
with the commit named this way, and stops when a report names none or two
different ones.
