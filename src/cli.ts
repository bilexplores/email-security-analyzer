#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { analyzeEmail } from './analyze.js';
import { FixtureResolver, type FixtureData } from './dns/resolver.js';
import type { AnalysisReport } from './types.js';

const USAGE = `email-security-analyzer - check an email's authentication and signature

Usage:
  email-security-analyzer <message.eml> [options]
  cat message.eml | email-security-analyzer - [options]

Options:
  --ip <address>        Client IP that delivered the message. Default: read from Received.
  --sender <address>    Envelope sender. Default: the Return-Path header.
  --helo <name>         HELO name, used when the envelope sender is empty.
  --fixtures <file>     DNS answers as JSON, instead of real lookups. Useful offline.
  --json                Print the full report as JSON.
  --help                Show this text.
  --version             Show the version.

Exit status: 0 always when the message could be analysed, 2 on a usage or read error.
`;

interface CliOptions {
  file?: string;
  ip?: string;
  sender?: string;
  helo?: string;
  fixtures?: string;
  json: boolean;
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = { json: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case '--ip':
        options.ip = argv[++i];
        break;
      case '--sender':
        options.sender = argv[++i];
        break;
      case '--helo':
        options.helo = argv[++i];
        break;
      case '--fixtures':
        options.fixtures = argv[++i];
        break;
      case '--json':
        options.json = true;
        break;
      case '--help':
      case '-h':
        process.stdout.write(USAGE);
        process.exit(0);
        break;
      case '--version':
        process.stdout.write('0.1.0\n');
        process.exit(0);
        break;
      default:
        if (arg.startsWith('-') && arg !== '-') {
          process.stderr.write(`Unknown option: ${arg}\n\n${USAGE}`);
          process.exit(2);
        }
        options.file = arg;
    }
  }
  return options;
}

async function readStdin(): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

function printReport(report: AnalysisReport): void {
  const line = (label: string, status: string, text: string): void => {
    process.stdout.write(`${label.padEnd(7)} ${status.padEnd(8)} ${text}\n`);
  };

  process.stdout.write(`From:    ${report.from ? `${report.from.name ? `${report.from.name} ` : ''}<${report.from.address}>` : '(none)'}\n`);
  process.stdout.write(`To:      ${report.to.join(', ') || '(none)'}\n`);
  process.stdout.write(`Subject: ${report.subject ?? '(none)'}\n`);
  process.stdout.write(`Date:    ${report.date ?? '(none)'}\n`);
  process.stdout.write(`IP:      ${report.senderIp ?? '(unknown)'}\n\n`);

  line('SPF', report.spf.status, report.spf.explanation);
  if (report.dkim.length === 0) {
    line('DKIM', 'none', 'No DKIM-Signature header.');
  }
  for (const signature of report.dkim) {
    line('DKIM', signature.status, signature.explanation);
  }
  line('DMARC', report.dmarc.status, report.dmarc.explanation);
  line('S/MIME', report.smime.status, report.smime.explanation);

  process.stdout.write(`\nVerdict: ${report.verdict}\n`);
  for (const sentence of report.summary) process.stdout.write(`  - ${sentence}\n`);
}

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));
  if (!options.file) {
    process.stderr.write(USAGE);
    process.exit(2);
  }

  let raw: Buffer;
  try {
    raw = options.file === '-' ? await readStdin() : await readFile(options.file);
  } catch (error) {
    process.stderr.write(`Could not read ${options.file}: ${(error as Error).message}\n`);
    process.exit(2);
  }

  let resolver;
  if (options.fixtures) {
    const data = JSON.parse(await readFile(options.fixtures, 'utf8')) as FixtureData;
    resolver = new FixtureResolver(data);
  }

  const report = await analyzeEmail(raw, {
    resolver,
    senderIp: options.ip,
    sender: options.sender,
    helo: options.helo,
  });

  if (options.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    printReport(report);
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`email-security-analyzer failed: ${(error as Error).stack ?? String(error)}\n`);
  process.exit(1);
});
