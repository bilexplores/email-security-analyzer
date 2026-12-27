import type { Resolver } from '../dns/resolver.js';
import { DnsTemporaryError } from '../dns/resolver.js';
import { isAligned, organizationalDomain } from '../dns/org-domain.js';
import type { DkimResult, DmarcResult, SpfResult } from '../types.js';
import { parseDmarcRecord, selectDmarcRecord, DmarcSyntaxError, type DmarcPolicy } from './record.js';

export interface DmarcEvaluationOptions {
  /** The domain in the From header. DMARC is about the domain a person sees. */
  fromDomain: string;
  spf: SpfResult;
  dkim: DkimResult[];
  resolver: Resolver;
}

async function lookupPolicy(
  resolver: Resolver,
  domain: string,
): Promise<{ record?: string; multiple: boolean }> {
  const answers = await resolver.txt(`_dmarc.${domain}`);
  return selectDmarcRecord(answers);
}

/** Evaluate DMARC: is either SPF or DKIM aligned with the From domain, and what does the domain want done? */
export async function evaluateDmarc(options: DmarcEvaluationOptions): Promise<DmarcResult> {
  const fromDomain = options.fromDomain.toLowerCase().replace(/\.$/, '');
  const orgDomain = organizationalDomain(fromDomain);

  const base: DmarcResult = {
    status: 'none',
    domain: fromDomain,
    alignmentMode: { dkim: 'relaxed', spf: 'relaxed' },
    alignedSpf: false,
    alignedDkim: false,
    disposition: 'none',
    explanation: '',
    errors: [],
  };

  if (!fromDomain) {
    return { ...base, explanation: 'The message has no usable From domain, so there is no DMARC policy to apply.' };
  }

  let policyDomain = fromDomain;
  let lookup: { record?: string; multiple: boolean };
  try {
    lookup = await lookupPolicy(options.resolver, fromDomain);
    if (!lookup.record && !lookup.multiple && orgDomain !== fromDomain) {
      const orgLookup = await lookupPolicy(options.resolver, orgDomain);
      if (orgLookup.record || orgLookup.multiple) {
        lookup = orgLookup;
        policyDomain = orgDomain;
      }
    }
  } catch (error) {
    if (error instanceof DnsTemporaryError) {
      return {
        ...base,
        status: 'temperror',
        explanation: `The DMARC record lookup failed temporarily (${error.code}).`,
        errors: [error.message],
      };
    }
    throw error;
  }

  if (lookup.multiple) {
    return {
      ...base,
      status: 'permerror',
      policyDomain,
      explanation: `${policyDomain} publishes more than one DMARC record, which is a permanent error.`,
    };
  }
  if (!lookup.record) {
    return {
      ...base,
      status: 'none',
      explanation: `No DMARC record at _dmarc.${fromDomain}${orgDomain !== fromDomain ? ` or _dmarc.${orgDomain}` : ''}, so the From domain asks receivers for nothing.`,
    };
  }

  let record;
  try {
    record = parseDmarcRecord(lookup.record);
  } catch (error) {
    if (error instanceof DmarcSyntaxError) {
      return {
        ...base,
        status: 'permerror',
        policyDomain,
        record: lookup.record,
        explanation: `The DMARC record at _dmarc.${policyDomain} is invalid: ${error.message}.`,
      };
    }
    throw error;
  }

  const effectivePolicy: DmarcPolicy =
    policyDomain !== fromDomain ? (record.subdomainPolicy ?? record.policy) : record.policy;

  // SPF only counts for DMARC when the identity was MAIL FROM, and only when it aligns.
  const alignedSpf =
    options.spf.status === 'pass' &&
    options.spf.identity === 'mailfrom' &&
    isAligned(options.spf.domain, fromDomain, record.aspf);
  const alignedDkim = options.dkim.some(
    (signature) => signature.status === 'pass' && isAligned(signature.domain, fromDomain, record.adkim),
  );
  const pass = alignedSpf || alignedDkim;

  const result: DmarcResult = {
    ...base,
    status: pass ? 'pass' : 'fail',
    policyDomain,
    record: record.raw,
    policy: record.policy,
    effectivePolicy,
    alignmentMode: { dkim: record.adkim, spf: record.aspf },
    alignedSpf,
    alignedDkim,
    pct: record.pct,
    disposition: pass ? 'none' : effectivePolicy,
  };

  const alignmentNote = [
    alignedSpf ? `SPF passed for ${options.spf.domain} and aligns` : `SPF ${options.spf.status}${options.spf.status === 'pass' ? ' but does not align' : ''}`,
    alignedDkim ? 'a DKIM signature passed and aligns' : 'no DKIM signature passed and aligned',
  ].join('; ');

  if (pass) {
    result.explanation = `DMARC passed for ${fromDomain}: ${alignmentNote}.`;
  } else {
    const sampling =
      record.pct < 100 ? ` The policy applies to ${record.pct}% of messages (pct=${record.pct}).` : '';
    result.explanation = `DMARC failed for ${fromDomain}: ${alignmentNote}. The domain asks receivers to ${effectivePolicy === 'none' ? 'take no action (p=none), but to report' : effectivePolicy}.${sampling}`;
  }
  return result;
}
