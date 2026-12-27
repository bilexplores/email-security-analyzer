/**
 * Live check: exercises the analyser against real DNS. Not part of `npm test`,
 * because tests must run without network access. Run with `npm run live-check`.
 */
import { NodeResolver } from '../src/dns/resolver.js';
import { evaluateSpf } from '../src/spf/evaluate.js';
import { evaluateDmarc } from '../src/dmarc/evaluate.js';
import { verifyDkim } from '../src/dkim/verify.js';
import { parseMessage } from '../src/raw/parse.js';
import { analyzeEmail } from '../src/analyze.js';

const resolver = new NodeResolver();

async function main(): Promise<void> {
  // 209.85.220.41 is a Google sending address; 203.0.113.10 is TEST-NET-3 and belongs to nobody.
  const google = await evaluateSpf({ ip: '209.85.220.41', sender: 'someone@gmail.com', helo: 'mail-sor-f41.google.com', resolver });
  const outsider = await evaluateSpf({ ip: '203.0.113.10', sender: 'someone@gmail.com', helo: 'mail.example.net', resolver });
  const dmarc = await evaluateDmarc({ fromDomain: 'google.com', spf: google, dkim: [], resolver });

  console.log('SPF gmail.com from a Google address:', google.status, '-', google.explanation);
  console.log('SPF gmail.com from TEST-NET-3:      ', outsider.status, '-', outsider.explanation);
  console.log('DMARC google.com with that SPF:     ', dmarc.status, '-', dmarc.explanation);
  console.log('DMARC google.com record:            ', dmarc.record ?? '(none)');

  // A message with no DKIM signature, analysed with real DNS for SPF and DMARC.
  const raw = [
    'Return-Path: <someone@gmail.com>',
    'Received: from mail-sor-f41.google.com (mail-sor-f41.google.com [209.85.220.41])',
    '\tby mx.example.net with ESMTPS id abc123',
    'From: Someone <someone@gmail.com>',
    'To: Bilal <bilal@example.net>',
    'Subject: Live check',
    'Date: Mon, 14 Dec 2026 09:12:00 +0100',
    'Message-ID: <live-check@mail.example.net>',
    '',
    'Hello from a live DNS check.',
  ].join('\r\n');
  const report = await analyzeEmail(raw, { resolver });
  console.log('\nFull analysis of a synthetic message:');
  console.log('  SPF:  ', report.spf.status);
  console.log('  DKIM: ', report.dkim.length === 0 ? 'none' : report.dkim.map((r) => r.status).join(', '));
  console.log('  DMARC:', report.dmarc.status, `(policy ${report.dmarc.effectivePolicy ?? 'none'})`);
  console.log('  verdict:', report.verdict);

  // Parsing and signature machinery on an unsigned message: no crash, clear answer.
  const unsigned = parseMessage(raw);
  const signatures = await verifyDkim(unsigned, { resolver });
  console.log('  DKIM signatures found:', signatures.length);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
