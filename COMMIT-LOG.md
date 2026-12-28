# Commit log

One line per day: date, commit subject, and why it was worth doing.

- 2026-12-27 feat(cli): add --require to gate on the verdict with an exit code — a report that always exited 0 could not reject mail in a pipeline.
- 2026-12-28 ci: run the test suite on Node 20 and 22 for every push — the 66 tests were only ever run on one machine, by hand.
- 2026-12-28 ci: use the current major of the checkout and setup-node actions — every run printed two deprecation warnings about the actions' Node 20 runtime.
