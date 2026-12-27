import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateDmarc } from '../src/dmarc/evaluate.js';
import { parseDmarcRecord, selectDmarcRecord, DmarcSyntaxError } from '../src/dmarc/record.js';
import { isAligned, organizationalDomain } from '../src/dns/org-domain.js';
import type { DkimResult, SpfResult } from '../src/types.js';
import { fixtureDns } from './helpers.js';

const resolver = fixtureDns();

function spfResult(status: SpfResult['status'], domain: string): SpfResult {
  return { status, domain, identity: 'mailfrom', ip: '203.0.113.10', dnsLookups: 1, explanation: 'test', errors: [] };
}

function dkimResult(status: DkimResult['status'], domain: string): DkimResult {
  return {
    status,
    domain,
    selector: 'test',
    algorithm: 'rsa-sha256',
    canonicalization: 'relaxed/relaxed',
    bodyHashMatch: status === 'pass',
    signatureValid: status === 'pass',
    signedHeaders: ['from'],
    errors: [],
    explanation: 'test',
  };
}

test('DMARC passes when SPF aligns with the From domain', async () => {
  const result = await evaluateDmarc({
    fromDomain: 'example.org',
    spf: spfResult('pass', 'example.org'),
    dkim: [],
    resolver,
  });
  assert.equal(result.status, 'pass');
  assert.equal(result.alignedSpf, true);
  assert.equal(result.disposition, 'none');
  assert.equal(result.policy, 'reject');
});

test('DMARC passes when only DKIM aligns', async () => {
  const result = await evaluateDmarc({
    fromDomain: 'example.org',
    spf: spfResult('fail', 'example.org'),
    dkim: [dkimResult('pass', 'mail.example.org')],
    resolver,
  });
  assert.equal(result.status, 'pass');
  assert.equal(result.alignedDkim, true);
});

test('DMARC fails and asks for rejection when nothing aligns', async () => {
  const result = await evaluateDmarc({
    fromDomain: 'example.org',
    spf: spfResult('pass', 'example.net'),
    dkim: [dkimResult('fail', 'example.org')],
    resolver,
  });
  assert.equal(result.status, 'fail');
  assert.equal(result.disposition, 'reject');
  assert.match(result.explanation, /DMARC failed/);
});

test('DMARC does not count SPF when the identity was HELO', async () => {
  const heloSpf: SpfResult = { ...spfResult('pass', 'example.org'), identity: 'helo' };
  const result = await evaluateDmarc({ fromDomain: 'example.org', spf: heloSpf, dkim: [], resolver });
  assert.equal(result.alignedSpf, false);
  assert.equal(result.status, 'fail');
});

test('a subdomain without its own record uses the organizational record', async () => {
  const result = await evaluateDmarc({
    fromDomain: 'mail.example.org',
    spf: spfResult('pass', 'mail.example.org'),
    dkim: [],
    resolver,
  });
  assert.equal(result.policyDomain, 'example.org');
  assert.equal(result.effectivePolicy, 'reject');
  assert.equal(result.status, 'pass');
});

test('sp= applies to subdomains', async () => {
  const result = await evaluateDmarc({
    fromDomain: 'news.example.com',
    spf: spfResult('none', 'news.example.com'),
    dkim: [],
    resolver,
  });
  assert.equal(result.policyDomain, 'example.com');
  assert.equal(result.policy, 'reject');
  assert.equal(result.effectivePolicy, 'quarantine');
  assert.equal(result.disposition, 'quarantine');
});

test('strict alignment rejects a different subdomain', async () => {
  const strict = await evaluateDmarc({
    fromDomain: 'redirect.example',
    spf: spfResult('none', 'redirect.example'),
    dkim: [dkimResult('pass', 'sub.redirect.example')],
    resolver,
  });
  assert.equal(strict.alignmentMode.dkim, 'strict');
  assert.equal(strict.alignedDkim, false);
  assert.equal(strict.status, 'fail');
  assert.equal(strict.pct, 50);
  assert.match(strict.explanation, /pct=50/);

  const same = await evaluateDmarc({
    fromDomain: 'redirect.example',
    spf: spfResult('none', 'redirect.example'),
    dkim: [dkimResult('pass', 'redirect.example')],
    resolver,
  });
  assert.equal(same.status, 'pass');
});

test('no record means no policy', async () => {
  const result = await evaluateDmarc({ fromDomain: 'nxdomain.example', spf: spfResult('none', 'nxdomain.example'), dkim: [], resolver });
  assert.equal(result.status, 'none');
  assert.equal(result.disposition, 'none');
});

test('two DMARC records are a permanent error', async () => {
  const result = await evaluateDmarc({ fromDomain: 'multi.example', spf: spfResult('none', 'multi.example'), dkim: [], resolver });
  assert.equal(result.status, 'permerror');
});

test('an invalid policy value is a permanent error', async () => {
  const result = await evaluateDmarc({ fromDomain: 'broken.example', spf: spfResult('none', 'broken.example'), dkim: [], resolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /p= must be/);
});

test('record parsing reads alignment, percentage and reporting addresses', () => {
  const record = parseDmarcRecord('v=DMARC1; p=quarantine; sp=reject; adkim=s; aspf=r; pct=25; rua=mailto:a@example.org,mailto:b@example.org');
  assert.equal(record.policy, 'quarantine');
  assert.equal(record.subdomainPolicy, 'reject');
  assert.equal(record.adkim, 'strict');
  assert.equal(record.aspf, 'relaxed');
  assert.equal(record.pct, 25);
  assert.deepEqual(record.rua, ['mailto:a@example.org', 'mailto:b@example.org']);
  assert.throws(() => parseDmarcRecord('v=DMARC1; p=maybe'), DmarcSyntaxError);
  assert.throws(() => parseDmarcRecord('v=DMARC1'), DmarcSyntaxError);
  assert.equal(selectDmarcRecord([['v=spf1 -all'], ['v=DMARC1; p=none']]).record, 'v=DMARC1; p=none');
});

test('organizational domains and alignment', () => {
  assert.equal(organizationalDomain('mail.example.co.uk'), 'example.co.uk');
  assert.equal(organizationalDomain('a.b.example.com'), 'example.com');
  assert.equal(organizationalDomain('example.com'), 'example.com');
  assert.equal(organizationalDomain('user.github.io'), 'user.github.io');
  assert.equal(isAligned('mail.example.com', 'example.com', 'relaxed'), true);
  assert.equal(isAligned('mail.example.com', 'example.com', 'strict'), false);
  assert.equal(isAligned('example.com', 'example.com', 'strict'), true);
  assert.equal(isAligned('example.com', 'example.net', 'relaxed'), false);
});
