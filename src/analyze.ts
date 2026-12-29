import { Buffer } from 'node:buffer';
import { FixtureResolver, NodeResolver, type FixtureData, type Resolver } from './dns/resolver.js';
import {
  findSenderIp,
  getHeader,
  getHeaders,
  parseAddressList,
  parseMessage,
  type ParsedMessage,
} from './raw/parse.js';
import { evaluateSpf } from './spf/evaluate.js';
import { verifyDkim } from './dkim/verify.js';
import { evaluateDmarc } from './dmarc/evaluate.js';
import { verifySmime } from './smime/verify.js';
import {
  buildSummary,
  decideVerdict,
  dkimFinding,
  dmarcFinding,
  headerFindings,
  smimeFinding,
  spfFinding,
} from './explain.js';
import type { AnalysisReport, SpfResult } from './types.js';

export interface AnalyzeOptions {
  /** Defaults to real DNS. Pass a FixtureResolver to run offline. */
  resolver?: Resolver;
  /** The client IP that connected to your mail server. Falls back to the topmost Received header. */
  senderIp?: string;
  /** Envelope sender, when you have it. Falls back to the Return-Path header. */
  sender?: string;
  /** HELO name, used for a null envelope sender. */
  helo?: string;
  /** Evaluation time, for certificate validity. Defaults to now. */
  now?: Date;
}

export { FixtureResolver };
export type { FixtureData };

function guessHelo(message: ParsedMessage): string {
  for (const header of getHeaders(message.headers, 'received')) {
    const match = /\bfrom\s+([A-Za-z0-9._-]+)/.exec(header.value);
    if (match) return match[1].replace(/\.$/, '');
  }
  return '';
}

function spfSkipped(domain: string, ip: string, reason: string): SpfResult {
  return {
    status: 'none',
    domain,
    identity: 'mailfrom',
    ip,
    dnsLookups: 0,
    explanation: reason,
    errors: [],
  };
}

/**
 * Read a raw message and report what can be established about it:
 * SPF, DKIM, DMARC and S/MIME, with an explanation for each.
 */
export async function analyzeEmail(raw: Buffer | string, options: AnalyzeOptions = {}): Promise<AnalysisReport> {
  const message = parseMessage(raw);
  const resolver = options.resolver ?? new NodeResolver();
  const now = options.now ?? new Date();

  const from = parseAddressList(getHeader(message.headers, 'from'))[0];
  const returnPath = parseAddressList(getHeader(message.headers, 'return-path'))[0];
  const replyTo = parseAddressList(getHeader(message.headers, 'reply-to'))[0];
  const to = parseAddressList(getHeader(message.headers, 'to'));
  const senderIp = options.senderIp ?? findSenderIp(message.headers) ?? '';
  const sender = options.sender ?? returnPath?.address ?? '';
  const helo = options.helo ?? guessHelo(message);
  const fromDomain = from?.domain ?? '';

  const dkim = await verifyDkim(message, { resolver, now: options.now });

  let spf: SpfResult;
  if (!senderIp) {
    spf = spfSkipped(fromDomain, '', 'No sending IP address is available: the message has no Received header with one. Pass --ip (or the senderIp option) to evaluate SPF.');
  } else if (!options.sender && !returnPath) {
    spf = spfSkipped(fromDomain, senderIp, 'The message has no Return-Path header, so the envelope sender is unknown. SPF is about the envelope sender, so it cannot be evaluated from the message alone; pass --sender (or the sender option).');
  } else {
    spf = await evaluateSpf({ ip: senderIp, sender, helo, resolver });
  }

  const dmarc = await evaluateDmarc({ fromDomain, spf, dkim, resolver });
  const smime = verifySmime(message, { now });

  const findings = [
    spfFinding(spf),
    ...dkim.map(dkimFinding),
    dmarcFinding(dmarc),
    smimeFinding(smime),
    ...headerFindings({
      fromDomain: fromDomain || undefined,
      returnPathDomain: returnPath?.domain,
      replyToDomain: replyTo?.domain,
      hasFrom: Boolean(from),
    }),
  ];

  const verdict = decideVerdict(dmarc, smime);

  return {
    from: from ? { name: from.name, address: from.address, domain: from.domain } : undefined,
    replyTo: replyTo?.address,
    returnPath: returnPath?.address,
    to: to.map((mailbox) => mailbox.address),
    subject: getHeader(message.headers, 'subject'),
    date: getHeader(message.headers, 'date'),
    messageId: getHeader(message.headers, 'message-id'),
    senderIp: senderIp || undefined,
    spf,
    dkim,
    dmarc,
    smime,
    findings,
    verdict,
    summary: buildSummary(verdict, dmarc, smime, dkim),
  };
}
