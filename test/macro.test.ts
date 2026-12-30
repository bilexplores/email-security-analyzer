import assert from 'node:assert/strict';
import test from 'node:test';
import { FixtureResolver } from '../src/dns/resolver.js';
import { evaluateSpf } from '../src/spf/evaluate.js';
import { expandMacros, MacroError, type MacroValues } from '../src/spf/macro.js';

// The inputs RFC 7208 section 7.4 uses for its expansion examples.
const rfcValues: MacroValues = {
  sender: 'strong-bad@email.example.com',
  local: 'strong-bad',
  senderDomain: 'email.example.com',
  domain: 'email.example.com',
  ip: '192.0.2.3',
  helo: 'mail.email.example.com',
  validatedDomain: 'mx.example.org',
};

const rfc6Values: MacroValues = { ...rfcValues, ip: '2001:db8::cb01' };

test('the RFC 7208 section 7.4 examples expand as the RFC says', () => {
  const cases: [string, string][] = [
    ['%{s}', 'strong-bad@email.example.com'],
    ['%{o}', 'email.example.com'],
    ['%{d}', 'email.example.com'],
    ['%{d4}', 'email.example.com'],
    ['%{d3}', 'email.example.com'],
    ['%{d2}', 'example.com'],
    ['%{d1}', 'com'],
    ['%{dr}', 'com.example.email'],
    ['%{d2r}', 'example.email'],
    ['%{l}', 'strong-bad'],
    ['%{l-}', 'strong.bad'],
    ['%{lr}', 'strong-bad'],
    ['%{lr-}', 'bad.strong'],
    ['%{l1r-}', 'strong'],
  ];
  for (const [spec, expected] of cases) {
    assert.equal(expandMacros(spec, rfcValues), expected, spec);
  }
});

test('the RFC 7208 section 7.4 macro-strings expand as the RFC says', () => {
  const cases: [string, string][] = [
    ['%{ir}.%{v}._spf.%{d2}', '3.2.0.192.in-addr._spf.example.com'],
    ['%{lr-}.lp._spf.%{d2}', 'bad.strong.lp._spf.example.com'],
    ['%{lr-}.lp.%{ir}.%{v}._spf.%{d2}', 'bad.strong.lp.3.2.0.192.in-addr._spf.example.com'],
    ['%{ir}.%{v}.%{l1r-}.lp._spf.%{d2}', '3.2.0.192.in-addr.strong.lp._spf.example.com'],
    ['%{d2}.trusted-domains.example.net', 'example.com.trusted-domains.example.net'],
  ];
  for (const [spec, expected] of cases) {
    assert.equal(expandMacros(spec, rfcValues), expected, spec);
  }
});

test('an IPv6 address expands to its nibbles, reversed when asked', () => {
  assert.equal(
    expandMacros('%{ir}.%{v}._spf.%{d2}', rfc6Values),
    '1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com',
  );
  assert.equal(expandMacros('%{i}', rfc6Values).split('.').length, 32);
});

test('the literals %% %_ and %- expand as the RFC says', () => {
  assert.equal(expandMacros('100%%', rfcValues), '100%');
  assert.equal(expandMacros('a%_b', rfcValues), 'a b');
  assert.equal(expandMacros('a%-b', rfcValues), 'a%20b');
});

test('an uppercase macro expands as lowercase and is URL-escaped', () => {
  assert.equal(expandMacros('%{S}', rfcValues), 'strong-bad%40email.example.com');
});

test('a macro without a value expands to unknown for %{p}', () => {
  assert.equal(expandMacros('%{p}', { ...rfcValues, validatedDomain: undefined }), 'unknown');
});

test('the macros that belong to exp= text are rejected in a domain spec', () => {
  for (const spec of ['%{c}', '%{r}', '%{t}']) {
    assert.throws(() => expandMacros(spec, rfcValues), MacroError, spec);
  }
});

test('a percent that starts nothing is an error', () => {
  assert.throws(() => expandMacros('%x.example.org', rfcValues), /must be followed by/);
  assert.throws(() => expandMacros('%{d', rfcValues), /missing its closing/);
});

test('an unknown macro letter and a zero digit are errors', () => {
  assert.throws(() => expandMacros('%{z}', rfcValues), /is not an SPF macro/);
  assert.throws(() => expandMacros('%{d0}', rfcValues), /must not be zero/);
});

test('an expansion longer than a domain name loses left-hand labels', () => {
  const long = { ...rfcValues, local: `${'a'.repeat(60)}.${'b'.repeat(60)}.${'c'.repeat(60)}.${'d'.repeat(60)}` };
  const expanded = expandMacros('%{l}.example.com', long);
  assert.ok(expanded.length <= 253, `${expanded.length} characters`);
  assert.ok(expanded.endsWith('.example.com'));
});

const macroResolver = new FixtureResolver({
  txt: {
    'macro.example': ['v=spf1 exists:%{d}.check.example -all'],
    'per-user.example': ['v=spf1 exists:%{l}.users.%{o} -all'],
    'ip-check.example': ['v=spf1 exists:%{ir}.%{v}.list.example -all'],
    'ptr-check.example': ['v=spf1 exists:%{p}.check.example -all'],
    'exp-macro.example': ['v=spf1 exists:%{c}.check.example -all'],
    'bad-macro.example': ['v=spf1 exists:%(ir).sbl.example -all'],
  },
  a: {
    'macro.example.check.example': ['192.0.2.1'],
    'alice.users.per-user.example': ['192.0.2.1'],
    '3.2.0.192.in-addr.list.example': ['192.0.2.1'],
    'mail.ptr-check.example': ['192.0.2.3'],
    'mail.ptr-check.example.check.example': ['192.0.2.1'],
  },
  ptr: {
    '192.0.2.3': ['mail.ptr-check.example'],
  },
});

test('a macro in a mechanism is expanded before the lookup', async () => {
  const result = await evaluateSpf({ ip: '198.51.100.9', sender: 'alice@macro.example', helo: 'mail.macro.example', resolver: macroResolver });
  assert.equal(result.status, 'pass');
  assert.match(result.explanation, /exists:%\{d\}\.check\.example/);
});

test('%{l} and %{o} expand from the envelope sender', async () => {
  const result = await evaluateSpf({ ip: '198.51.100.9', sender: 'alice@per-user.example', helo: 'mail.per-user.example', resolver: macroResolver });
  assert.equal(result.status, 'pass');
});

test('%{ir} and %{v} build a reversed lookup name', async () => {
  const result = await evaluateSpf({ ip: '192.0.2.3', sender: 'a@ip-check.example', helo: 'mail.ip-check.example', resolver: macroResolver });
  assert.equal(result.status, 'pass');
});

test('%{p} uses the validated PTR name of the client', async () => {
  const result = await evaluateSpf({ ip: '192.0.2.3', sender: 'a@ptr-check.example', helo: 'mail.ptr-check.example', resolver: macroResolver });
  assert.equal(result.status, 'pass');
});

test('a macro that only belongs in exp= text is a permanent error', async () => {
  const result = await evaluateSpf({ ip: '192.0.2.3', sender: 'a@exp-macro.example', helo: 'mail.exp-macro.example', resolver: macroResolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /only allowed in exp= text/);
});

test('a malformed macro is a permanent error, not a silent miss', async () => {
  const result = await evaluateSpf({ ip: '192.0.2.3', sender: 'a@bad-macro.example', helo: 'mail.bad-macro.example', resolver: macroResolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /could not be expanded/);
});
