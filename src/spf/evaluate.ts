import type { Resolver } from '../dns/resolver.js';
import { DnsTemporaryError } from '../dns/resolver.js';
import type { SpfResult, SpfStatus } from '../types.js';
import { ipInNetwork, isIpv4, isIpv6 } from './ip.js';
import { expandExplanation, expandMacros, hasMacro, MacroError } from './macro.js';
import {
  parseSpfRecord,
  selectSpfRecord,
  senderDomain,
  SpfSyntaxError,
  type Mechanism,
  type SpfRecord,
} from './record.js';

/** RFC 7208 section 4.6.4: at most 10 DNS-querying mechanisms and at most 2 void lookups. */
const MAX_LOOKUPS = 10;
const MAX_VOID_LOOKUPS = 2;
const MAX_MX = 10;
const MAX_DEPTH = 10;

class SpfLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpfLimitError';
  }
}

interface State {
  lookups: number;
  voidLookups: number;
}

interface DomainOutcome {
  result: SpfStatus;
  record?: string;
  matched?: string;
  explanation: string;
  /** The exp= domain spec of the record that produced a fail. */
  exp?: string;
  /** The domain whose record produced the result, which is what %{d} means in its exp= text. */
  failingDomain?: string;
}

interface MechanismOutcome {
  matched: boolean;
  error?: 'temperror' | 'permerror';
  note?: string;
}

/** The values a macro can read, minus the domain of the record being evaluated. */
interface MacroContext {
  sender: string;
  local: string;
  senderDomain: string;
  ip: string;
  helo: string;
}

export interface SpfEvaluationOptions {
  /** The connecting client IP. SPF is about the IP, not about the headers. */
  ip: string;
  /** Envelope sender (MAIL FROM). Empty string means a null reverse-path. */
  sender: string;
  /** HELO/EHLO name, used when the sender is null. */
  helo: string;
  resolver: Resolver;
  /** Evaluation time, used by the t macro in exp= text. Defaults to now. */
  now?: Date;
}

function countLookup(state: State): void {
  state.lookups += 1;
  if (state.lookups > MAX_LOOKUPS) {
    throw new SpfLimitError(`SPF evaluation needed more than ${MAX_LOOKUPS} DNS lookups`);
  }
}

function countVoid(state: State): void {
  state.voidLookups += 1;
  if (state.voidLookups > MAX_VOID_LOOKUPS) {
    throw new SpfLimitError(`SPF evaluation exceeded ${MAX_VOID_LOOKUPS} void DNS lookups`);
  }
}

async function resolveAddresses(
  resolver: Resolver,
  name: string,
  want6: boolean,
): Promise<{ v4: string[]; v6: string[] }> {
  const v4 = await resolver.a(name);
  const v6 = want6 ? await resolver.aaaa(name) : [];
  return { v4, v6 };
}

/**
 * The validated domain name of an IP, for the %{p} macro (RFC 7208 section 5.5): a PTR name whose
 * own address lookup contains the IP. The record's domain is preferred, then a subdomain of it.
 */
async function validatedDomainName(
  resolver: Resolver,
  ip: string,
  domain: string,
  state: State,
): Promise<string | undefined> {
  countLookup(state);
  const names = await resolver.ptr(ip);
  if (names.length === 0) {
    countVoid(state);
    return undefined;
  }
  const validated: string[] = [];
  for (const name of names) {
    countLookup(state);
    const { v4, v6 } = await resolveAddresses(resolver, name, isIpv6(ip));
    if (v4.length === 0 && v6.length === 0) {
      countVoid(state);
      continue;
    }
    if (v4.includes(ip) || v6.includes(ip)) validated.push(name.toLowerCase().replace(/\.$/, ''));
  }
  if (validated.length === 0) return undefined;
  return validated.find((name) => name === domain) ?? validated.find((name) => name.endsWith(`.${domain}`)) ?? validated[0];
}

/**
 * Fetch the domain's own explanation for a fail (RFC 7208 section 6.2). Any DNS error, a missing
 * record, more than one record or a syntax error means "as if no exp modifier was given", so this
 * returns undefined rather than failing the check.
 */
async function fetchExplanation(
  expSpec: string,
  domain: string,
  macros: MacroContext,
  resolver: Resolver,
  now: Date,
): Promise<string | undefined> {
  const state: State = { lookups: 0, voidLookups: 0 };
  try {
    const target = await expandDomainSpec(expSpec, domain, resolver, state, macros);
    const records = await resolver.txt(target);
    if (records.length !== 1) return undefined;
    const text = expandExplanation(records[0].join(''), { ...macros, domain }, { clientIp: macros.ip, now });
    // RFC 7208 section 6.2: the explanation has to be US-ASCII.
    const ascii = text.replace(/[^\x20-\x7E]/g, '').trim();
    return ascii === '' ? undefined : ascii;
  } catch {
    return undefined;
  }
}

/** Expand a domain spec, resolving %{p} only when the spec asks for it. */
async function expandDomainSpec(
  spec: string,
  domain: string,
  resolver: Resolver,
  state: State,
  macros: MacroContext,
): Promise<string> {
  if (!hasMacro(spec)) return spec.toLowerCase().replace(/\.$/, '');
  const validatedDomain = /%\{[pP]/.test(spec) ? await validatedDomainName(resolver, macros.ip, domain, state) : undefined;
  return expandMacros(spec, { ...macros, domain, validatedDomain }).toLowerCase().replace(/\.$/, '');
}

async function matchMechanism(
  mechanism: Mechanism,
  domain: string,
  ip: string,
  resolver: Resolver,
  state: State,
  depth: number,
  macros: MacroContext,
): Promise<MechanismOutcome> {
  let target: string;
  try {
    target = await expandDomainSpec(mechanism.value || domain, domain, resolver, state, macros);
  } catch (error) {
    if (error instanceof MacroError) {
      return {
        matched: false,
        error: 'permerror',
        note: `The macro in "${mechanism.raw}" could not be expanded: ${error.message}.`,
      };
    }
    throw error;
  }
  const want6 = isIpv6(ip);

  switch (mechanism.name) {
    case 'all':
      return { matched: true };

    case 'ip4':
      if (!isIpv4(ip)) return { matched: false };
      return { matched: ipInNetwork(ip, mechanism.value ?? '', mechanism.cidr4, undefined) };

    case 'ip6':
      if (!isIpv6(ip)) return { matched: false };
      return { matched: ipInNetwork(ip, mechanism.value ?? '', undefined, mechanism.cidr6) };

    case 'a': {
      countLookup(state);
      const { v4, v6 } = await resolveAddresses(resolver, target, want6);
      if (v4.length === 0 && v6.length === 0) countVoid(state);
      const hit4 = v4.some((address) => ipInNetwork(ip, address, mechanism.cidr4 ?? 32, undefined));
      const hit6 = v6.some((address) => ipInNetwork(ip, address, undefined, mechanism.cidr6 ?? 128));
      return { matched: hit4 || hit6 };
    }

    case 'mx': {
      countLookup(state);
      const records = await resolver.mx(target);
      if (records.length === 0) {
        countVoid(state);
        return { matched: false };
      }
      const sorted = [...records].sort((a, b) => a.priority - b.priority).slice(0, MAX_MX);
      for (const record of sorted) {
        countLookup(state);
        const { v4, v6 } = await resolveAddresses(resolver, record.exchange, want6);
        if (v4.length === 0 && v6.length === 0) countVoid(state);
        if (v4.some((address) => ipInNetwork(ip, address, mechanism.cidr4 ?? 32, undefined))) {
          return { matched: true, note: `MX host ${record.exchange} resolves to the sending address` };
        }
        if (v6.some((address) => ipInNetwork(ip, address, undefined, mechanism.cidr6 ?? 128))) {
          return { matched: true, note: `MX host ${record.exchange} resolves to the sending address` };
        }
      }
      return { matched: false };
    }

    case 'ptr': {
      countLookup(state);
      const names = await resolver.ptr(ip);
      if (names.length === 0) {
        countVoid(state);
        return { matched: false };
      }
      for (const name of names) {
        if (!(name === target || name.endsWith(`.${target}`))) continue;
        countLookup(state);
        const { v4, v6 } = await resolveAddresses(resolver, name, want6);
        if (v4.length === 0 && v6.length === 0) countVoid(state);
        if (v4.includes(ip) || v6.includes(ip)) {
          return { matched: true, note: `reverse DNS name ${name} resolves back to ${ip}` };
        }
      }
      return { matched: false };
    }

    case 'exists': {
      countLookup(state);
      const addresses = await resolver.a(target);
      if (addresses.length === 0) countVoid(state);
      return { matched: addresses.length > 0 };
    }

    case 'include': {
      countLookup(state);
      const included = await checkDomain(target, ip, resolver, state, depth + 1, macros);
      if (included.result === 'pass') return { matched: true, note: `${target} passed its own SPF check` };
      if (included.result === 'temperror') return { matched: false, error: 'temperror', note: included.explanation };
      if (included.result === 'none' || included.result === 'permerror') {
        return { matched: false, error: 'permerror', note: included.explanation };
      }
      return { matched: false };
    }

    default:
      return { matched: false };
  }
}

const QUALIFIER_STATUS: Record<string, SpfStatus> = {
  '+': 'pass',
  '-': 'fail',
  '~': 'softfail',
  '?': 'neutral',
};

async function checkDomain(
  domain: string,
  ip: string,
  resolver: Resolver,
  state: State,
  depth: number,
  macros: MacroContext,
): Promise<DomainOutcome> {
  if (depth > MAX_DEPTH) {
    throw new SpfLimitError('SPF include/redirect chain is too deep');
  }

  let txtRecords: string[][];
  try {
    txtRecords = await resolver.txt(domain);
  } catch (error) {
    if (error instanceof DnsTemporaryError) {
      return { result: 'temperror', explanation: `DNS lookup for ${domain} failed temporarily (${error.code}).` };
    }
    throw error;
  }

  const { record, multiple } = selectSpfRecord(txtRecords);
  if (multiple) {
    return {
      result: 'permerror',
      explanation: `${domain} publishes more than one SPF record, which is a permanent error.`,
    };
  }
  if (!record) {
    return { result: 'none', explanation: `${domain} publishes no SPF record.` };
  }

  let parsed: SpfRecord;
  try {
    parsed = parseSpfRecord(record);
  } catch (error) {
    if (error instanceof SpfSyntaxError) {
      return {
        result: 'permerror',
        record,
        explanation: `The SPF record for ${domain} is invalid: ${error.message}.`,
      };
    }
    throw error;
  }

  for (const mechanism of parsed.mechanisms) {
    let outcome: MechanismOutcome;
    try {
      outcome = await matchMechanism(mechanism, domain, ip, resolver, state, depth, macros);
    } catch (error) {
      if (error instanceof DnsTemporaryError) {
        return { result: 'temperror', record, explanation: `DNS lookup failed temporarily (${error.code}) while evaluating "${mechanism.raw}".` };
      }
      throw error;
    }
    if (outcome.error === 'temperror') {
      return { result: 'temperror', record, explanation: outcome.note ?? 'A nested SPF check failed temporarily.' };
    }
    if (outcome.error === 'permerror') {
      return { result: 'permerror', record, explanation: outcome.note ?? 'A nested SPF check failed permanently.' };
    }
    if (!outcome.matched) continue;

    const status = QUALIFIER_STATUS[mechanism.qualifier] ?? 'neutral';
    const note = outcome.note ? ` (${outcome.note})` : '';
    return {
      result: status,
      record,
      matched: mechanism.raw,
      explanation: `${ip} matched "${mechanism.raw}" in ${domain}'s SPF record${note}, so the result is ${status}.`,
      ...(status === 'fail' && parsed.exp ? { exp: parsed.exp, failingDomain: domain } : {}),
    };
  }

  if (parsed.redirect) {
    countLookup(state);
    let redirectTarget: string;
    try {
      redirectTarget = await expandDomainSpec(parsed.redirect, domain, resolver, state, macros);
    } catch (error) {
      if (error instanceof MacroError) {
        return {
          result: 'permerror',
          record,
          explanation: `The macro in redirect=${parsed.redirect} could not be expanded: ${error.message}.`,
        };
      }
      throw error;
    }
    const redirected = await checkDomain(redirectTarget, ip, resolver, state, depth + 1, macros);
    if (redirected.result === 'none') {
      return {
        result: 'permerror',
        record,
        explanation: `${domain} redirects to ${redirectTarget}, which publishes no SPF record.`,
      };
    }
    return {
      result: redirected.result,
      record,
      matched: redirected.matched,
      explanation: `${domain}'s record has no matching mechanism and redirects to ${redirectTarget}: ${redirected.explanation}`,
      exp: redirected.exp,
      failingDomain: redirected.failingDomain,
    };
  }

  return {
    result: 'neutral',
    record,
    explanation: `${domain}'s SPF record has no mechanism that matches ${ip} and no redirect, so the result is neutral.`,
  };
}

/** Evaluate SPF for one message: which policy applies, and does this client IP pass it? */
export async function evaluateSpf(options: SpfEvaluationOptions): Promise<SpfResult> {
  const ip = options.ip.trim();
  const sender = options.sender.trim();
  const helo = options.helo.trim().replace(/\.$/, '');
  const identity: 'mailfrom' | 'helo' = sender === '' ? 'helo' : 'mailfrom';
  const domain = identity === 'helo' ? helo.toLowerCase() : senderDomain(sender);
  const state: State = { lookups: 0, voidLookups: 0 };
  // RFC 7208 section 4.3: a sender with no local-part gets "postmaster", and %{s} shows it.
  const effectiveSender = sender === '' ? `postmaster@${helo}` : sender;
  const at = effectiveSender.lastIndexOf('@');
  const macros: MacroContext = {
    sender: effectiveSender,
    local: at <= 0 ? 'postmaster' : effectiveSender.slice(0, at),
    senderDomain: domain,
    ip,
    helo,
  };

  const base = {
    domain,
    identity,
    ip,
    helo,
    dnsLookups: 0,
    errors: [] as string[],
  };

  if (!ip || (!isIpv4(ip) && !isIpv6(ip))) {
    return {
      ...base,
      status: 'none',
      explanation: ip
        ? `"${ip}" is not a valid IP address, so SPF cannot be evaluated.`
        : 'No sending IP address was supplied, so SPF cannot be evaluated.',
    };
  }
  if (!domain) {
    return {
      ...base,
      status: 'none',
      explanation: 'Neither the envelope sender nor the HELO name has a domain, so there is no policy to look up.',
    };
  }

  try {
    const outcome = await checkDomain(domain, ip, options.resolver, state, 0, macros);
    const explanationText =
      outcome.result === 'fail' && outcome.exp
        ? await fetchExplanation(outcome.exp, outcome.failingDomain ?? domain, macros, options.resolver, options.now ?? new Date())
        : undefined;
    return {
      ...base,
      status: outcome.result,
      record: outcome.record,
      matchedMechanism: outcome.matched,
      dnsLookups: state.lookups,
      explanation: outcome.explanation,
      ...(explanationText ? { explanationText } : {}),
    };
  } catch (error) {
    if (error instanceof SpfLimitError) {
      return {
        ...base,
        status: 'permerror',
        dnsLookups: state.lookups,
        explanation: error.message,
        errors: [error.message],
      };
    }
    if (error instanceof DnsTemporaryError) {
      return {
        ...base,
        status: 'temperror',
        dnsLookups: state.lookups,
        explanation: `DNS lookup failed temporarily (${error.code}).`,
        errors: [error.message],
      };
    }
    throw error;
  }
}
