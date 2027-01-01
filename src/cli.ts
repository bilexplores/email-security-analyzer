#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { analyzeEmail } from './analyze.js';
import { FixtureResolver, type FixtureData } from './dns/resolver.js';
import type { AnalysisReport, Verdict } from './types.js';

// Read from the package manifest rather than repeating the number, so --version cannot drift.
const { version: VERSION } = createRequire(import.meta.url)('../../package.json') as { version: string };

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
  --require <verdict>   Exit 3 unless the verdict is at least <verdict>: trusted,
                        unverified or suspicious. For gating in a pipeline.
  --help                Show this text.
  --version             Show the version.

Exit status: 0 when the message could be analysed, 3 when --require is not met,
2 on a usage or read error.
`;

interface CliOptions {
  file?: string;
  ip?: string;
  sender?: string;
  helo?: string;
  fixtures?: string;
  json: boolean;
  require?: Verdict;
}

/** Worst verdict wins: a suspicious message is worse than one that could not be checked. */
const VERDICT_SEVERITY: Record<Verdict, number> = { trusted: 0, unverified: 1, suspicious: 2 };

const VERDICT_NAMES: Verdict[] = ['trusted', 'unverified', 'suspicious'];

function parseRequiredVerdict(value: string | undefined): Verdict {
  const verdict = VERDICT_NAMES.find((name) => name === value);
  if (!verdict) {
    process.stderr.write(`--require expects one of ${VERDICT_NAMES.join(', ')}, not "${value ?? ''}"\n\n${USAGE}`);
    process.exit(2);
  }
  return verdict;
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
      case '--require':
        options.require = parseRequiredVerdict(argv[++i]);
        break;
      case '--help':
      case '-h':
        process.stdout.write(USAGE);
        process.exit(0);
        break;
      case '--version':
        process.stdout.write(`${VERSION}\n`);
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
  if (report.spf.explanationText) {
    // RFC 7208 section 6.2: say where the text came from, because it is the domain's own words.
    process.stdout.write(`${' '.repeat(17)}${report.spf.domain} explains: ${report.spf.explanationText}\n`);
  }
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

  if (options.require && VERDICT_SEVERITY[report.verdict] > VERDICT_SEVERITY[options.require]) {
    process.stderr.write(`Verdict ${report.verdict} does not meet --require ${options.require}\n`);
    process.exitCode = 3;
  }
}

main().catch((error: unknown) => {
  process.stderr.write(`email-security-analyzer failed: ${(error as Error).stack ?? String(error)}\n`);
  process.exit(1);
});
