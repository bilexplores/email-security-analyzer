import assert from 'node:assert/strict';
import test from 'node:test';
import { parseMimeEntity, parseMessage } from '../src/raw/parse.js';
import { parsePkcs7 } from '../src/smime/pkcs7.js';
import { verifySmime } from '../src/smime/verify.js';
import { fixtureBuffer } from './helpers.js';

test('verifies a clear-signed message and reports the signer', () => {
  const result = verifySmime(parseMessage(fixtureBuffer('smime-signed.eml')));
  assert.equal(result.status, 'valid');
  assert.equal(result.signatureValid, true);
  assert.equal(result.contentDigestValid, true);
  assert.equal(result.chainComplete, true);
  assert.equal(result.trustedAnchor, false);
  assert.equal(result.signedContentType, 'text/plain');
  assert.equal(result.chain.length, 2);
  assert.equal(result.chain[0].isCA, false);
  assert.equal(result.chain[1].isCA, true);
  assert.ok(result.chain[0].extendedKeyUsage.includes('emailProtection'));
  assert.deepEqual(result.signer?.emailAddresses, ['alice@example.org']);
  assert.equal(result.signer?.matchesFrom, true);
  assert.match(result.signer?.subject ?? '', /Alice Example/);
  assert.match(result.explanation, /not in the system trust store/);
  assert.deepEqual(result.errors, []);
});

test('rejects a message changed after signing', () => {
  const result = verifySmime(parseMessage(fixtureBuffer('smime-tampered.eml')));
  assert.equal(result.status, 'invalid');
  assert.equal(result.contentDigestValid, false);
  assert.equal(result.signatureValid, true);
  assert.match(result.errors.join(' '), /message digest/);
  assert.match(result.explanation, /invalid/);
});

test('verifies an opaque signed-data message', () => {
  const result = verifySmime(parseMessage(fixtureBuffer('smime-opaque.eml')));
  assert.equal(result.status, 'valid');
  assert.equal(result.signatureValid, true);
  assert.equal(result.signer?.emailAddresses[0], 'alice@example.org');
});

test('reports an unsigned message', () => {
  const result = verifySmime(parseMessage(fixtureBuffer('unsigned.eml')));
  assert.equal(result.status, 'unsigned');
  assert.equal(result.signatureValid, false);
  assert.deepEqual(result.chain, []);
});

test('notes certificate expiry against a later clock', () => {
  const later = new Date('2040-01-01T00:00:00Z');
  const result = verifySmime(parseMessage(fixtureBuffer('smime-signed.eml')), { now: later });
  assert.equal(result.status, 'valid');
  assert.ok(result.errors.some((error) => /expired/.test(error)));
});

test('reads the PKCS#7 structure out of the signature part', () => {
  const entity = parseMimeEntity(fixtureBuffer('smime-signed.eml'));
  assert.equal(entity.contentType.full, 'multipart/signed');
  const signaturePart = entity.parts[1];
  const signed = parsePkcs7(signaturePart.body);
  assert.equal(signed.signerInfos.length, 1);
  assert.ok(signed.certificates.length >= 2);
  const signer = signed.signerInfos[0];
  assert.equal(signer.digestAlgorithm, 'sha256');
  assert.equal(signer.signatureKind, 'rsa');
  assert.ok(signer.messageDigest && signer.messageDigest.length === 32);
  assert.equal(signer.contentType, '1.2.840.113549.1.7.1');
});
