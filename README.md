# email-security-analyzer

[![CI](https://github.com/bilexplores/email-security-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/bilexplores/email-security-analyzer/actions/workflows/ci.yml)

An email authentication analyser for Node. Given a raw message, it evaluates SPF, DKIM and
DMARC with real DNS lookups, verifies S/MIME signatures and certificate chains, and explains in
plain language what passed, what failed and why.

It is a command line tool and a small library. TypeScript, no runtime dependencies.

## What it does

| Check | What is actually evaluated |
| --- | --- |
| SPF | Fetches the sender domain's SPF record and evaluates it for the client IP: `ip4`, `ip6`, `a`, `mx`, `ptr`, `exists`, `include`, `redirect`, qualifiers, CIDR lengths, the 10-lookup limit and the 2-void-lookup limit. Macros (`%{d}`, `%{ir}`, `%{l1r-}` and the rest of RFC 7208 section 7) are expanded before every domain lookup, including `%{p}` and the uppercase URL-escaped form. On a fail, the domain's own `exp=` explanation is fetched and expanded too. |
| DKIM | Parses every `DKIM-Signature` header, canonicalises the body (simple or relaxed), compares the body hash, rebuilds the signed header set from the `h=` list and verifies the RSA or Ed25519 signature against the key published at `selector._domainkey.domain`. A signature whose `x=` expiration has passed is reported as a failure even when the cryptography checks out, and `t=` and `x=` are reported in the result. |
| DMARC | Fetches `_dmarc.<from-domain>`, falls back to the organizational domain, applies `p=`, `sp=`, `pct=`, `adkim=`, `aspf=`, and reports whether SPF or DKIM aligned with the domain a person sees in the From line. |
| S/MIME | Finds the signed part, parses the PKCS#7 SignedData itself, checks the message digest in the signed attributes, verifies the signature over the signed attributes, builds the certificate chain and checks whether it reaches a root in the trust store. Every issuer in the chain has to be a CA, so a certificate that merely chains to a root cannot sign anything on the way there. |

Every check returns a status, the evidence it used (the matched SPF mechanism, the `d=` and `s=`
of a DKIM signature, the DMARC record, the certificate chain) and a sentence explaining the
outcome. The report ends with a verdict: `trusted`, `suspicious` or `unverified`.

## Install and run

```bash
npm install
npm test          # builds, then runs the test suite (no network needed)
npm run build
node dist/src/cli.js message.eml
```

Or after `npm link`:

```bash
email-security-analyzer message.eml
cat message.eml | email-security-analyzer -
```

Example, using the bundled fixture and its recorded DNS answers:

```
$ node dist/src/cli.js test/fixtures/dkim-signed.eml --fixtures test/fixtures/dns.json
From:    Alice Example <alice@example.org>
To:      bob@example.net
Subject: Invoice 1042
Date:    Mon, 14 Dec 2026 09:12:00 +0100
IP:      203.0.113.10

SPF     pass     203.0.113.10 matched "ip4:203.0.113.0/24" in example.org's SPF record, so the result is pass.
DKIM    pass     The DKIM signature from example.org (selector sel1) is valid: the body hash matches and the RSA signature over 5 signed headers verifies.
DMARC   pass     DMARC passed for example.org: SPF passed for example.org and aligns; a DKIM signature passed and aligns.
S/MIME  unsigned The message is not S/MIME signed: it has no multipart/signed or signed-data part.

Verdict: trusted
  - The From domain example.org authorised this message (DMARC passed).
```

Options:

```
--ip <address>      Client IP that delivered the message. Default: the topmost Received header.
--sender <address>  Envelope sender. Default: the Return-Path header.
--helo <name>       HELO name, used when the envelope sender is empty.
--fixtures <file>   DNS answers as JSON instead of real lookups (see test/fixtures/dns.json).
--json              Print the full report as JSON.
--require <verdict> Exit 3 unless the verdict is at least trusted, unverified or suspicious.
```

`--require` turns the report into a gate. `--require trusted` exits 0 only for a message whose
From domain authorised it, and 3 for anything else, so a pipeline can reject what it cannot
vouch for:

```bash
email-security-analyzer incoming.eml --require trusted || mv incoming.eml quarantine/
```

The report is printed either way; only the exit status changes. The order is
`trusted` < `unverified` < `suspicious`, so `--require unverified` still rejects a message that
failed the domain's own policy but accepts one that could not be checked at all.

When a message fails SPF and the domain publishes an `exp=` record, the report quotes it and says
whose words they are, because that text comes from the domain rather than from this tool:

```
SPF     fail     203.0.113.10 matched "-all" in explain.example's SPF record, so the result is fail.
                 explain.example explains: Mail from explain.example should only be sent by its own servers.
```

SPF is about the SMTP envelope, and the envelope is not part of the message. If the message has
no `Return-Path` header and you do not pass `--sender`, email-security-analyzer says SPF could not be evaluated
instead of guessing from the From line.

## Library

```ts
import { analyzeEmail, NodeResolver, FixtureResolver } from 'email-security-analyzer';

const report = await analyzeEmail(rawMessage, {
  resolver: new NodeResolver(),   // or a FixtureResolver for offline use
  senderIp: '203.0.113.10',       // optional, otherwise read from Received
  sender: 'alice@example.org',    // optional, otherwise read from Return-Path
});

console.log(report.verdict);          // 'trusted' | 'suspicious' | 'unverified'
console.log(report.dkim[0]?.status);  // 'pass' | 'fail' | 'permerror' | 'temperror'
console.log(report.summary);          // the reasons, as sentences
```

The individual checks are exported too (`evaluateSpf`, `verifyDkim`, `evaluateDmarc`,
`verifySmime`), as are the parsers (`parseMessage`, `parseMimeEntity`, `parseSpfRecord`,
`parseDmarcRecord`, `parsePkcs7`), so they can be used on their own.

`x=` is compared against the clock of the machine that runs the check. `analyzeEmail` takes an optional
`now` for that comparison, which is also what the S/MIME certificate check uses, so a stored message
can be replayed as of the time it arrived.

A `Resolver` is five methods: `txt`, `a`, `aaaa`, `mx`, `ptr`. Implement it to plug in a cache,
a DNS-over-HTTPS client, or your own fixtures.

## What it does not do

- No ARC, no BIMI, no MTA-STS, no TLS-RPT, no DMARC aggregate or forensic report parsing.
- The `exp=` explanation is fetched and shown when the result is a fail, but a check never fails
  because of it: a missing, doubled or malformed explanation is treated as if the record had none,
  as RFC 7208 section 6.2 requires. The `c`, `r` and `t` macros are legal only in that text, so a
  domain spec that uses them is reported as a permanent error.
- DMARC alignment uses a fixed list of common multi-label public suffixes, not the full Public
  Suffix List. An unusual public suffix not in the list is treated as a registrable domain.
- No DNSSEC validation. Answers are whatever the resolver returns.
- S/MIME: signatures are checked, encrypted messages are not decrypted, revocation (CRL/OCSP) is
  not checked, and the trust anchor is the root store bundled with Node rather than the
  operating system's. A chain that reaches a bundled root is reported as trusted; one that ends
  at a certificate inside the message is reported as complete but not trusted.
- A message that was signed before its certificate expired but delivered afterwards will be
  reported with an expiry error. There is no signing-time evidence in S/MIME without a
  timestamp token, which this does not parse.
- One message at a time. No server, no queue, no rate limiting.

## Design notes and trade-offs

**Zero runtime dependencies.** DKIM needs RSA/Ed25519 verification, which Node's `crypto` module
provides. S/MIME needs PKCS#7 parsing, which Node does not expose, so `src/smime/der.ts` and
`src/smime/pkcs7.ts` are a small DER reader and a SignedData parser written for this project
(about 350 lines together). The trade-off: a full CMS library covers more of the standard than
this does. Unsupported algorithms and structures produce an explicit error rather than a
plausible-looking wrong answer, and the tests pin the paths that are covered. The benefit is that
a reader can audit every line that touches a signature, and there is nothing to install.

**Macros are expanded, not guessed at.** RFC 7208 section 7 lets a record build a domain from the
sender, the client IP or the record's own domain, which is how per-user and per-IP lists are
published. The expansion follows the RFC's own examples in `test/macro.test.ts`, including the
digit, reverse and delimiter transformers, the URL-escaped uppercase form and the 253-character
truncation. A malformed macro is a permanent error, which is what the RFC asks for and is safer
than treating the mechanism as a miss.

**DNS behind an interface.** The checks never call `dns` directly; they take a `Resolver`. That is
what lets the tests run offline with recorded answers, and it is why the test suite can assert
on failure modes (missing keys, two SPF records, too many lookups) that are awkward to produce
against live DNS.

**Fixtures come from other implementations.** The DKIM fixture was signed with `dkimpy`, a Python
implementation, and the S/MIME fixtures with `openssl smime`. If verification were only tested
against messages signed by this same code, a shared misunderstanding of the canonicalisation
rules would pass unnoticed. `scripts/generate-fixtures.sh` regenerates both.

**Line endings are normalised during canonicalisation.** Real messages arrive with CRLF, but
files saved on disk often have LF. Canonicalisation converts to CRLF first, which is what a
conforming signer would have done. A message whose body contained bare CR or LF bytes that were
part of the signed content would be reported as a body-hash mismatch; that is rare and would
have broken for most receivers anyway.

**The verdict is about authentication, not truth.** `trusted` means the From domain authorised
the message (DMARC passed). It does not mean the content is accurate, and it does not mean the
sender is a good actor. `suspicious` means the message failed the domain's own policy or its
signature does not hold up.

## Tests

```bash
npm test
```

61 tests across parsing, SPF, DKIM, DMARC, S/MIME, the report and the CLI. They run without
network access: DNS answers come from `test/fixtures/dns.json`. `npm run live-check` runs the
same machinery against real DNS and prints what it found.

## Licence

MIT. See `LICENSE`.
