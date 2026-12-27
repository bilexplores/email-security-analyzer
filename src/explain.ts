import type { DkimResult, DmarcResult, Finding, SmimeResult, SpfResult, Verdict } from './types.js';

const SPF_FINDING_STATUS: Record<SpfResult['status'], Finding['status']> = {
  pass: 'pass',
  fail: 'fail',
  softfail: 'warn',
  neutral: 'warn',
  none: 'info',
  permerror: 'warn',
  temperror: 'warn',
};

export function spfFinding(spf: SpfResult): Finding {
  return {
    check: 'spf',
    status: SPF_FINDING_STATUS[spf.status],
    summary: spf.explanation,
    detail: spf.record ? `Record: ${spf.record}` : undefined,
  };
}

export function dkimFinding(result: DkimResult): Finding {
  const status: Finding['status'] =
    result.status === 'pass' ? 'pass' : result.status === 'fail' ? 'fail' : 'warn';
  return {
    check: 'dkim',
    status,
    summary: result.explanation,
    detail: result.errors.length > 0 ? `Problems: ${result.errors.join('; ')}` : undefined,
  };
}

export function dmarcFinding(result: DmarcResult): Finding {
  const status: Finding['status'] =
    result.status === 'pass'
      ? 'pass'
      : result.status === 'fail'
        ? result.disposition === 'none'
          ? 'warn'
          : 'fail'
        : result.status === 'none'
          ? 'info'
          : 'warn';
  return {
    check: 'dmarc',
    status,
    summary: result.explanation,
    detail: result.record ? `Record: ${result.record}` : undefined,
  };
}

export function smimeFinding(result: SmimeResult): Finding {
  if (result.status === 'unsigned') {
    return {
      check: 'smime',
      status: 'info',
      summary: 'The message carries no S/MIME signature. Nothing is known about who wrote it beyond the mail headers.',
    };
  }
  if (result.status === 'valid') {
    return {
      check: 'smime',
      status: result.trustedAnchor ? 'pass' : 'warn',
      summary: result.explanation,
      detail: result.signer ? `Signer: ${result.signer.subject}` : undefined,
    };
  }
  return {
    check: 'smime',
    status: result.status === 'invalid' ? 'fail' : 'warn',
    summary: result.explanation,
    detail: result.errors.length > 0 ? `Problems: ${result.errors.join('; ')}` : undefined,
  };
}

export interface HeaderFacts {
  fromDomain?: string;
  returnPathDomain?: string;
  replyToDomain?: string;
  hasFrom: boolean;
}

export function headerFindings(facts: HeaderFacts): Finding[] {
  const findings: Finding[] = [];
  if (!facts.hasFrom) {
    findings.push({ check: 'headers', status: 'fail', summary: 'The message has no From header.' });
  }
  if (facts.fromDomain && facts.returnPathDomain && facts.fromDomain !== facts.returnPathDomain) {
    findings.push({
      check: 'headers',
      status: 'warn',
      summary: `The envelope sender (${facts.returnPathDomain}) differs from the From domain (${facts.fromDomain}). Mailing lists do this legitimately; spoofed mail does it too.`,
    });
  }
  if (facts.fromDomain && facts.replyToDomain && facts.fromDomain !== facts.replyToDomain) {
    findings.push({
      check: 'headers',
      status: 'warn',
      summary: `Replies go to ${facts.replyToDomain}, not to the From domain ${facts.fromDomain}. Check that this is intended before replying.`,
    });
  }
  return findings;
}

/**
 * The verdict is about the message's authentication, not about whether its content is true.
 * A pass means the From domain authorised the message; a valid S/MIME signature means the
 * content was not changed after signing.
 */
export function decideVerdict(dmarc: DmarcResult, smime: SmimeResult): Verdict {
  if (smime.status === 'invalid' || smime.status === 'unparsed') return 'suspicious';
  if (dmarc.status === 'fail' && (dmarc.disposition === 'reject' || dmarc.disposition === 'quarantine')) {
    return 'suspicious';
  }
  if (dmarc.status === 'pass') return 'trusted';
  return 'unverified';
}

export function buildSummary(verdict: Verdict, dmarc: DmarcResult, smime: SmimeResult, dkim: DkimResult[] = []): string[] {
  const lines: string[] = [];
  if (verdict === 'trusted') {
    lines.push(`The From domain ${dmarc.domain} authorised this message (DMARC passed).`);
  } else if (verdict === 'suspicious') {
    if (smime.status === 'invalid' || smime.status === 'unparsed') {
      lines.push('The S/MIME signature does not hold up, so the content may have been changed in transit.');
    }
    if (dmarc.status === 'fail' && dmarc.disposition !== 'none') {
      lines.push(`The From domain did not authorise this message and asks for it to be ${dmarc.disposition === 'reject' ? 'rejected' : 'quarantined'}.`);
    }
  } else {
    if (dmarc.status === 'none') lines.push(`No DMARC policy is published for ${dmarc.domain || 'the From domain'}, so domain authentication cannot be judged.`);
    else if (dmarc.status === 'fail') lines.push('DMARC failed, but the domain asks for no action, so the message is unverified rather than condemned.');
    else lines.push('The message could not be tied to its From domain.');
    if (smime.status === 'unsigned') lines.push('It is not S/MIME signed either, so nothing confirms the author.');
  }
  if (smime.status === 'valid' && !smime.trustedAnchor) {
    lines.push('The S/MIME signature is cryptographically valid but its certificate chain does not reach a trusted root.');
  }
  const failedSignature = dkim.find((signature) => signature.status === 'fail');
  if (failedSignature) {
    lines.push(
      `A DKIM signature from ${failedSignature.domain || 'an unknown domain'} did not verify: the message may have been changed after signing. Mailing lists and forwarders do this legitimately.`,
    );
  }
  return lines;
}
