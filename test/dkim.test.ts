import assert from 'node:assert/strict';
import test from 'node:test';
import { Buffer } from 'node:buffer';
import { createHash, createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { FixtureResolver } from '../src/dns/resolver.js';
import { canonicalizeBody, canonicalizeBodyRelaxed, canonicalizeBodySimple, canonicalizeHeaderRelaxed, canonicalizeHeaderSimple } from '../src/dkim/canonicalize.js';
import { verifyDkim } from '../src/dkim/verify.js';
import { parseMessage } from '../src/raw/parse.js';
import { fixtureBuffer, fixtureDns } from './helpers.js';

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const publicKeyDer = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const keyResolver = new FixtureResolver({
  txt: { 'test._domainkey.example.org': [`v=DKIM1; k=rsa; p=${publicKeyDer}`] },
});

interface SignOptions {
  domain?: string;
  selector?: string;
  headerMode?: 'simple' | 'relaxed';
  bodyMode?: 'simple' | 'relaxed';
  length?: number;
  signedHeaders?: string[];
  /** t= tag, in seconds since the epoch. */
  timestamp?: number;
  /** x= tag, in seconds since the epoch. A string is written verbatim to test a malformed tag. */
  expires?: number | string;
}

/** Sign a message the way a signer would, so verification can be tested from both ends. */
function signMessage(message: string, key: KeyObject, options: SignOptions = {}): string {
  const domain = options.domain ?? 'example.org';
  const selector = options.selector ?? 'test';
  const headerMode = options.headerMode ?? 'relaxed';
  const bodyMode = options.bodyMode ?? 'relaxed';
  const signedHeaders = options.signedHeaders ?? ['from', 'to', 'subject', 'date', 'message-id'];
  const parsed = parseMessage(message);

  let body = canonicalizeBody(parsed.body, bodyMode);
  if (options.length !== undefined) body = body.subarray(0, options.length);
  const bodyHash = createHash('sha256').update(body).digest('base64');

  const lengthTag = options.length !== undefined ? `l=${options.length}; ` : '';
  const timestampTag = options.timestamp !== undefined ? `t=${options.timestamp}; ` : '';
  const expiresTag = options.expires !== undefined ? `x=${options.expires}; ` : '';
  const value = `v=1; a=rsa-sha256; c=${headerMode}/${bodyMode}; d=${domain}; s=${selector}; ${timestampTag}${expiresTag}${lengthTag}h=${signedHeaders.join(':')}; bh=${bodyHash}; b=`;

  const chunks: Buffer[] = [];
  const used = new Map<string, number>();
  for (const name of signedHeaders) {
    const matches = parsed.headers.filter((header) => header.name.toLowerCase() === name);
    const taken = used.get(name) ?? 0;
    used.set(name, taken + 1);
    const picked = matches[matches.length - 1 - taken];
    if (!picked) continue;
    chunks.push(
      headerMode === 'simple'
        ? canonicalizeHeaderSimple(picked.name, picked.rawValue)
        : canonicalizeHeaderRelaxed(picked.name, picked.rawValue),
    );
  }
  const rawValue = ` ${value}`;
  const headerForHash =
    headerMode === 'simple' ? canonicalizeHeaderSimple('DKIM-Signature', rawValue) : canonicalizeHeaderRelaxed('DKIM-Signature', rawValue);
  chunks.push(headerForHash.subarray(0, headerForHash.length - 2));

  const signer = createSign('RSA-SHA256');
  signer.update(Buffer.concat(chunks));
  const signature = signer.sign(key, 'base64');
  return `DKIM-Signature: ${value}${signature}\r\n${message}`;
}

const plainMessage = [
  'Return-Path: <alice@example.org>',
  'From: Alice Example <alice@example.org>',
  'To: Bob Example <bob@example.net>',
  'Subject: A message to sign',
  'Date: Mon, 14 Dec 2026 09:12:00 +0100',
  'Message-ID: <signed-1@example.org>',
  'MIME-Version: 1.0',
  'Content-Type: text/plain; charset=utf-8',
  '',
  'Hello Bob,',
  '',
  'This body will be signed.',
  '',
].join('\r\n');

test('verifies the dkimpy-signed fixture (independent signer)', async () => {
  const message = parseMessage(fixtureBuffer('dkim-signed.eml'));
  const results = await verifyDkim(message, { resolver: fixtureDns() });
  assert.equal(results.length, 1);
  const [result] = results;
  assert.equal(result.status, 'pass');
  assert.equal(result.domain, 'example.org');
  assert.equal(result.selector, 'sel1');
  assert.equal(result.algorithm, 'rsa-sha256');
  assert.equal(result.canonicalization, 'relaxed/relaxed');
  assert.equal(result.bodyHashMatch, true);
  assert.equal(result.signatureValid, true);
  assert.deepEqual(result.signedHeaders, ['from', 'to', 'subject', 'date', 'message-id']);
  assert.ok(result.keyBits && result.keyBits >= 2048);
});

test('detects a changed body in the fixture', async () => {
  const message = parseMessage(fixtureBuffer('dkim-tampered.eml'));
  const [result] = await verifyDkim(message, { resolver: fixtureDns() });
  assert.equal(result.status, 'fail');
  assert.equal(result.bodyHashMatch, false);
  assert.match(result.explanation, /body hash does not match/);
});

test('an unsigned message has no DKIM results', async () => {
  const results = await verifyDkim(parseMessage(plainMessage), { resolver: keyResolver });
  assert.deepEqual(results, []);
});

test('a missing public key is a permanent error', async () => {
  const message = parseMessage(fixtureBuffer('dkim-signed.eml'));
  const [result] = await verifyDkim(message, { resolver: new FixtureResolver({}) });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /No DKIM public key/);
});

test('signs and verifies with both canonicalization modes', async () => {
  for (const mode of ['relaxed', 'simple'] as const) {
    const signed = signMessage(plainMessage, privateKey, { headerMode: mode, bodyMode: mode });
    const [result] = await verifyDkim(parseMessage(signed), { resolver: keyResolver });
    assert.equal(result.status, 'pass', `${mode} signature should verify`);
    assert.equal(result.canonicalization, `${mode}/${mode}`);
  }
});

test('a changed header breaks the signature', async () => {
  const signed = signMessage(plainMessage, privateKey);
  const changed = signed.replace('Subject: A message to sign', 'Subject: A message to sign, but not really');
  const [result] = await verifyDkim(parseMessage(changed), { resolver: keyResolver });
  assert.equal(result.status, 'fail');
  assert.equal(result.bodyHashMatch, true);
  assert.equal(result.signatureValid, false);
});

test('l= lets a signer cover only the first part of the body', async () => {
  const parsed = parseMessage(plainMessage);
  const covered = canonicalizeBodyRelaxed(parsed.body).length;
  const signed = signMessage(plainMessage, privateKey, { length: covered });
  const withAddedText = signed.replace('This body will be signed.', 'This body will be signed.\r\nA footer added later.');
  const [result] = await verifyDkim(parseMessage(withAddedText), { resolver: keyResolver });
  assert.equal(result.status, 'pass');
  assert.equal(result.bodyHashMatch, true);
});

test('a signature that lists a missing header fails', async () => {
  const signed = signMessage(plainMessage, privateKey, {
    signedHeaders: ['from', 'to', 'subject', 'date', 'message-id', 'cc'],
  });
  const [result] = await verifyDkim(parseMessage(signed), { resolver: keyResolver });
  assert.equal(result.status, 'fail');
  assert.match(result.errors.join(' '), /"cc" is listed in h=/);
});

test('two signatures are both checked', async () => {
  const once = signMessage(plainMessage, privateKey, { selector: 'test' });
  const twice = signMessage(once, privateKey, { selector: 'test' });
  const results = await verifyDkim(parseMessage(twice), { resolver: keyResolver });
  assert.equal(results.length, 2);
  assert.deepEqual(results.map((result) => result.status), ['pass', 'pass']);
});

test('body canonicalization follows the RFC examples', () => {
  assert.equal(canonicalizeBodySimple(Buffer.from('Hello\r\n\r\n\r\n')).toString('latin1'), 'Hello\r\n');
  assert.equal(canonicalizeBodySimple(Buffer.from('')).toString('latin1'), '\r\n');
  assert.equal(canonicalizeBodySimple(Buffer.from('a\nb\n')).toString('latin1'), 'a\r\nb\r\n');
  assert.equal(canonicalizeBodyRelaxed(Buffer.from(' a  b \t c \r\n\r\n')).toString('latin1'), ' a b c\r\n');
  assert.equal(canonicalizeHeaderRelaxed('SUBJECT', '  Hello   World  ').toString('latin1'), 'subject:Hello World\r\n');
  assert.equal(canonicalizeHeaderSimple('Subject', ' Hello  World').toString('latin1'), 'Subject: Hello  World\r\n');
});

const signedAt = 1_800_000_000; // 2027-01-15T08:00:00Z

test('a signature inside its x= window passes and reports the window', async () => {
  const message = signMessage(plainMessage, privateKey, { timestamp: signedAt, expires: signedAt + 3600 });
  const [result] = await verifyDkim(parseMessage(message), {
    resolver: keyResolver,
    now: new Date((signedAt + 60) * 1000),
  });
  assert.equal(result.status, 'pass');
  assert.equal(result.signedAt, new Date(signedAt * 1000).toISOString());
  assert.equal(result.expiresAt, new Date((signedAt + 3600) * 1000).toISOString());
});

test('an expired signature does not pass, even though the signature verifies', async () => {
  const message = signMessage(plainMessage, privateKey, { timestamp: signedAt, expires: signedAt + 60 });
  const [result] = await verifyDkim(parseMessage(message), {
    resolver: keyResolver,
    now: new Date((signedAt + 61) * 1000),
  });
  assert.equal(result.status, 'fail');
  assert.equal(result.signatureValid, true);
  assert.equal(result.bodyHashMatch, true);
  assert.match(result.explanation, /expired on 2027-01-15T08:01:00\.000Z/);
});

test('a signature with no x= tag is judged on the signature alone', async () => {
  const message = signMessage(plainMessage, privateKey, { timestamp: signedAt });
  const [result] = await verifyDkim(parseMessage(message), {
    resolver: keyResolver,
    now: new Date((signedAt + 10 * 365 * 24 * 3600) * 1000),
  });
  assert.equal(result.status, 'pass');
  assert.equal(result.expiresAt, undefined);
});

test('a malformed x= tag is a permanent error', async () => {
  const message = signMessage(plainMessage, privateKey, { timestamp: signedAt, expires: 'soon' });
  const [result] = await verifyDkim(parseMessage(message), { resolver: keyResolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /x= tag "soon" is not a whole number/);
});

test('an x= earlier than t= is a permanent error', async () => {
  const message = signMessage(plainMessage, privateKey, { timestamp: signedAt, expires: signedAt - 60 });
  const [result] = await verifyDkim(parseMessage(message), { resolver: keyResolver });
  assert.equal(result.status, 'permerror');
  assert.match(result.explanation, /expires \(x=.*\) before it was made/);
});
