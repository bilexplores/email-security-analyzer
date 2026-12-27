import assert from 'node:assert/strict';
import test from 'node:test';
import {
  extractTextBody,
  findSenderIp,
  getHeader,
  getHeaders,
  parseAddressList,
  parseContentType,
  parseMessage,
  parseMimeEntity,
} from '../src/raw/parse.js';

test('parses folded headers and keeps the body separate', () => {
  const raw = [
    'From: Alice <alice@example.org>',
    'Subject: a subject that',
    '\tcontinues on a folded line',
    'X-Duplicate: one',
    'X-Duplicate: two',
    '',
    'Body line one',
    'Body line two',
  ].join('\r\n');
  const message = parseMessage(raw);
  assert.equal(getHeader(message.headers, 'subject'), 'a subject that continues on a folded line');
  assert.equal(getHeaders(message.headers, 'x-duplicate').length, 2);
  assert.equal(message.body.toString('utf8'), 'Body line one\r\nBody line two');
});

test('handles LF-only messages', () => {
  const message = parseMessage('From: a@example.org\nSubject: plain\n\nbody\n');
  assert.equal(getHeader(message.headers, 'subject'), 'plain');
  assert.equal(message.body.toString('utf8'), 'body\n');
});

test('decodes RFC 2047 encoded words', () => {
  const message = parseMessage('Subject: =?utf-8?B?R3LDvMOfZSBhdXMgQmVybGlu?=\r\n\r\nx');
  assert.equal(getHeader(message.headers, 'subject'), 'Grüße aus Berlin');
});

test('parses address lists with names, groups and quoted commas', () => {
  const mailboxes = parseAddressList(
    '"Doe, John" <John@Example.COM>, Team: a@b.example, c@d.example;, bare@example.org (Bare)',
  );
  assert.deepEqual(
    mailboxes.map((mailbox) => mailbox.address),
    ['John@example.com', 'a@b.example', 'c@d.example', 'bare@example.org'],
  );
  assert.equal(mailboxes[0].name, 'Doe, John');
  assert.equal(mailboxes[0].domain, 'example.com');
});

test('parses content types with quoted parameters', () => {
  const contentType = parseContentType('multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256');
  assert.equal(contentType.full, 'multipart/signed');
  assert.equal(contentType.params['protocol'], 'application/pkcs7-signature');
  assert.equal(contentType.params['micalg'], 'sha-256');
});

test('walks a multipart body and decodes transfer encodings', () => {
  const raw = [
    'MIME-Version: 1.0',
    'Content-Type: multipart/mixed; boundary="sep"',
    '',
    '--sep',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: quoted-printable',
    '',
    'Hello=20Bob,',
    'this line is long but soft-wrapped=',
    ' here.',
    '--sep',
    'Content-Type: application/octet-stream; name="data.bin"',
    'Content-Transfer-Encoding: base64',
    '',
    'AAECAwQ=',
    '--sep--',
    '',
  ].join('\r\n');
  const entity = parseMimeEntity(Buffer.from(raw, 'latin1'));
  assert.equal(entity.contentType.full, 'multipart/mixed');
  assert.equal(entity.parts.length, 2);
  assert.equal(entity.parts[1].filename, 'data.bin');
  assert.deepEqual([...entity.parts[1].body], [0, 1, 2, 3, 4]);
  assert.equal(extractTextBody(entity), 'Hello Bob,\r\nthis line is long but soft-wrapped here.');
});

test('finds the sending IP in the topmost Received header', () => {
  const message = parseMessage(
    [
      'Received: from mail.example.org (mail.example.org [203.0.113.10])',
      '\tby mx.example.net with ESMTPS id abc',
      'Received: from other.example (other.example [198.51.100.7])',
      'From: a@example.org',
      '',
      'x',
    ].join('\r\n'),
  );
  assert.equal(findSenderIp(message.headers), '203.0.113.10');
});
