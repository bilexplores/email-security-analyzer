# Commit log

One line per day: date, commit subject, and why it was worth doing.

- 2026-12-27 feat(cli): add --require to gate on the verdict with an exit code — a report that always exited 0 could not reject mail in a pipeline.
- 2026-12-28 ci: run the test suite on Node 20 and 22 for every push — the 66 tests were only ever run on one machine, by hand.
- 2026-12-28 ci: use the current major of the checkout and setup-node actions — every run printed two deprecation warnings about the actions' Node 20 runtime.
- 2026-12-29 fix(dkim): fail a signature whose x= expiration has passed — an expired signature was reported as pass, which let it count towards a trusted verdict.
- 2026-12-30 feat(spf): expand RFC 7208 macros in domain specs — records using %{d} or %{ir} were rejected as a permanent error, so real policies could not be evaluated.
- 2026-12-31 feat(spf): fetch and expand the domain's exp= explanation on a fail — the tool had the reason for a rejection available and threw it away.
- 2027-01-01 fix(cli): read --version from the package manifest — the number was hard-coded and would have lied at the first release bump.
- 2027-01-02 fix(smime): require every issuer in the chain to be a CA — an end-entity certificate that chained to a root was accepted as an issuer, which RFC 5280 forbids.
