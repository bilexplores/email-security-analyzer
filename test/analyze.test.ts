import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeEmail } from '../src/analyze.js';
import { fixtureBuffer, fixtureDns } from './helpers.js';

const resolver = fixtureDns();

test('a properly signed and authenticated message is trusted', async () => {
  const report = await analyzeEmail(fixtureBuffer('dkim-signed.eml'), { resolver });
  assert.equal(report.from?.address, 'alice@example.org');
  assert.equal(report.senderIp, '203.0.113.10');
  assert.equal(report.spf.status, 'pass');
  assert.equal(report.dkim.length, 1);
  assert.equal(report.dkim[0].status, 'pass');
  assert.equal(report.dmarc.status, 'pass');
  assert.equal(report.smime.status, 'unsigned');
  assert.equal(report.verdict, 'trusted');
  assert.ok(report.findings.some((finding) => finding.check === 'dmarc' && finding.status === 'pass'));
  assert.ok(report.summary.length > 0);
});

test('a changed DKIM body is reported, even when SPF still carries the message', async () => {
  const report = await analyzeEmail(fixtureBuffer('dkim-tampered.eml'), { resolver });
  assert.equal(report.dkim[0].status, 'fail');
  assert.equal(report.dkim[0].bodyHashMatch, false);
  assert.equal(report.spf.status, 'pass');
  assert.equal(report.dmarc.status, 'pass');
  assert.ok(report.findings.some((finding) => finding.check === 'dkim' && finding.status === 'fail'));
});

test('an S/MIME signed message keeps its signature status in the report', async () => {
  const report = await analyzeEmail(fixtureBuffer('smime-signed.eml'), {
    resolver,
    senderIp: '203.0.113.10',
    sender: 'alice@example.org',
  });
  assert.equal(report.spf.status, 'pass');
  assert.equal(report.dmarc.status, 'pass');
  assert.equal(report.smime.status, 'valid');
  assert.equal(report.verdict, 'trusted');
  assert.ok(report.findings.some((finding) => finding.check === 'smime'));
});

test('without a Return-Path the SPF check explains what is missing', async () => {
  const report = await analyzeEmail(fixtureBuffer('smime-signed.eml'), { resolver, senderIp: '203.0.113.10' });
  assert.equal(report.spf.status, 'none');
  assert.match(report.spf.explanation, /Return-Path/);
});

test('a message from a domain that rejects unauthenticated mail is suspicious', async () => {
  const raw = [
    'Return-Path: <someone@example.net>',
    'Received: from mail.example.net (mail.example.net [198.51.100.9]) by mx.example.org',
    'From: Someone <someone@example.net>',
    'To: Bob <bob@example.org>',
    'Subject: Hello',
    'Date: Mon, 14 Dec 2026 09:12:00 +0100',
    '',
    'Body',
  ].join('\r\n');
  const report = await analyzeEmail(raw, { resolver });
  assert.equal(report.spf.status, 'fail');
  assert.equal(report.dmarc.status, 'fail');
  assert.equal(report.dmarc.disposition, 'none');
  assert.equal(report.verdict, 'unverified');
});

test('the report is serialisable', async () => {
  const report = await analyzeEmail(fixtureBuffer('dkim-signed.eml'), { resolver });
  const roundTripped = JSON.parse(JSON.stringify(report)) as typeof report;
  assert.equal(roundTripped.verdict, report.verdict);
  assert.equal(roundTripped.dkim[0].status, 'pass');
});
