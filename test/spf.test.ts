import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateSpf } from '../src/spf/evaluate.js';
import { parseSpfRecord, senderDomain, selectSpfRecord, SpfSyntaxError } from '../src/spf/record.js';
import { ipv4InCidr, ipv6InCidr, parseIpv6 } from '../src/spf/ip.js';
import { fixtureDns } from './helpers.js';

const resolver = fixtureDns();

test('SPF passes when the IP matches an ip4 mechanism', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'alice@example.org', helo: 'mail.example.org', resolver });
  assert.equal(result.status, 'pass');
  assert.equal(result.domain, 'example.org');
  assert.equal(result.identity, 'mailfrom');
  assert.equal(result.matchedMechanism, 'ip4:203.0.113.0/24');
});

test('SPF softfails on ~all', async () => {
  const result = await evaluateSpf({ ip: '198.51.100.5', sender: 'alice@example.org', helo: 'mail.example.org', resolver });
  assert.equal(result.status, 'softfail');
  assert.equal(result.matchedMechanism, '~all');
});

test('SPF follows include', async () => {
  const result = await evaluateSpf({ ip: '198.51.100.5', sender: 'a@spf-only.example', helo: 'mail.spf-only.example', resolver });
  assert.equal(result.status, 'pass');
  assert.match(result.explanation, /_spf\.example\.org/);
});

test('SPF follows redirect when nothing matches', async () => {
  const result = await evaluateSpf({ ip: '198.51.100.5', sender: 'a@redirect.example', helo: 'mail.redirect.example', resolver });
  assert.equal(result.status, 'pass');
});

test('SPF matches mx hosts', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@mx.example', helo: 'mail.mx.example', resolver });
  assert.equal(result.status, 'pass');
  assert.equal(result.matchedMechanism, 'mx');
});

test('SPF matches IPv6 with a CIDR', async () => {
  const result = await evaluateSpf({ ip: '2001:db8::1', sender: 'a@v6.example', helo: 'mail.v6.example', resolver });
  assert.equal(result.status, 'pass');
});

test('SPF uses HELO when the envelope sender is empty', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: '', helo: 'example.org', resolver });
  assert.equal(result.identity, 'helo');
  assert.equal(result.status, 'pass');
});

test('two SPF records on one name are a permanent error', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@multi.example', helo: 'mail.multi.example', resolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /more than one SPF record/);
});

test('an unknown mechanism is a permanent error', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@broken.example', helo: 'mail.broken.example', resolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /invalid/);
});

test('too many void lookups are a permanent error', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@void.example', helo: 'mail.void.example', resolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /void DNS lookups/);
});

test('more than 10 DNS lookups are a permanent error', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@loop1.example', helo: 'mail.loop1.example', resolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /more than 10 DNS lookups/);
});

test('a domain without a record returns none', async () => {
  const result = await evaluateSpf({ ip: '203.0.113.10', sender: 'a@nxdomain.example', helo: 'mail.nxdomain.example', resolver });
  assert.equal(result.status, 'none');
});

test('an invalid IP cannot be evaluated', async () => {
  const result = await evaluateSpf({ ip: 'not-an-ip', sender: 'a@example.org', helo: 'mail.example.org', resolver });
  assert.equal(result.status, 'none');
  assert.match(result.explanation, /not a valid IP/);
});

test('record parsing keeps qualifiers, CIDR and dual CIDR', () => {
  const record = parseSpfRecord('v=spf1 +ip4:192.0.2.0/24 ~ip6:2001:db8::/32 a:mail.example.org/24//64 mx ?all');
  assert.equal(record.mechanisms.length, 5);
  assert.equal(record.mechanisms[0].cidr4, 24);
  assert.equal(record.mechanisms[1].qualifier, '~');
  assert.equal(record.mechanisms[1].cidr6, 32);
  assert.equal(record.mechanisms[2].value, 'mail.example.org');
  assert.equal(record.mechanisms[2].cidr4, 24);
  assert.equal(record.mechanisms[2].cidr6, 64);
  assert.equal(record.mechanisms[4].qualifier, '?');
  assert.throws(() => parseSpfRecord('v=spf1 ip4:192.0.2.0/33'), SpfSyntaxError);
  assert.throws(() => parseSpfRecord('v=spf2.0 -all'), SpfSyntaxError);
});

test('record selection ignores TXT answers that are not SPF', () => {
  const selected = selectSpfRecord([['google-site-verification=abc'], ['v=spf1 -all']]);
  assert.equal(selected.record, 'v=spf1 -all');
  assert.equal(selected.multiple, false);
});

test('sender domain extraction', () => {
  assert.equal(senderDomain('Alice <alice@Example.ORG>'), 'example.org');
  assert.equal(senderDomain('alice@example.org'), 'example.org');
  assert.equal(senderDomain(''), '');
});

test('CIDR matching for both address families', () => {
  assert.equal(ipv4InCidr('192.0.2.200', '192.0.2.0', 24), true);
  assert.equal(ipv4InCidr('192.0.3.1', '192.0.2.0', 24), false);
  assert.equal(ipv4InCidr('10.1.2.3', '0.0.0.0', 0), true);
  assert.equal(ipv6InCidr('2001:db8::5', '2001:db8::', 32), true);
  assert.equal(ipv6InCidr('2001:db9::5', '2001:db8::', 32), false);
  assert.deepEqual(parseIpv6('::1'), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(parseIpv6('2001:db8::ffff:1.2.3.4'), [0x2001, 0xdb8, 0, 0, 0, 0xffff, 0x0102, 0x0304]);
});
