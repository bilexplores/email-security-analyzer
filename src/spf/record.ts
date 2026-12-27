/** SPF record parsing, per RFC 7208 section 12. */

export type Qualifier = '+' | '-' | '~' | '?';
export type MechanismName = 'all' | 'include' | 'a' | 'mx' | 'ptr' | 'ip4' | 'ip6' | 'exists';

export interface Mechanism {
  name: MechanismName;
  qualifier: Qualifier;
  /** Domain, IP address or network argument, depending on the mechanism. */
  value?: string;
  cidr4?: number;
  cidr6?: number;
  /** The mechanism as written in the record. */
  raw: string;
}

export interface SpfRecord {
  raw: string;
  mechanisms: Mechanism[];
  redirect?: string;
  exp?: string;
}

export class SpfSyntaxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SpfSyntaxError';
  }
}

function parseCidrParts(spec: string | undefined): { first?: number; second?: number } {
  if (!spec) return {};
  const [first, second] = spec.split('//');
  const out: { first?: number; second?: number } = {};
  if (first !== undefined && first !== '') {
    if (!/^\d{1,3}$/.test(first)) throw new SpfSyntaxError(`invalid CIDR length "${first}"`);
    out.first = Number(first);
  }
  if (second !== undefined && second !== '') {
    if (!/^\d{1,3}$/.test(second)) throw new SpfSyntaxError(`invalid CIDR length "${second}"`);
    out.second = Number(second);
  }
  return out;
}

function cidr4Of(spec: string | undefined): { cidr4?: number } {
  const parts = parseCidrParts(spec);
  if (parts.second !== undefined) throw new SpfSyntaxError('an IPv4 mechanism takes a single CIDR length');
  if (parts.first !== undefined && parts.first > 32) throw new SpfSyntaxError(`IPv4 CIDR length ${parts.first} is out of range`);
  return parts.first === undefined ? {} : { cidr4: parts.first };
}

function cidr6Of(spec: string | undefined): { cidr6?: number } {
  const parts = parseCidrParts(spec);
  if (parts.second !== undefined) throw new SpfSyntaxError('an IPv6 mechanism takes a single CIDR length');
  if (parts.first !== undefined && parts.first > 128) throw new SpfSyntaxError(`IPv6 CIDR length ${parts.first} is out of range`);
  return parts.first === undefined ? {} : { cidr6: parts.first };
}

/** "24" means /24 for IPv4, "24//64" means /24 for IPv4 and /64 for IPv6. */
function dualCidr(spec: string | undefined): { cidr4?: number; cidr6?: number } {
  const parts = parseCidrParts(spec);
  if (parts.first !== undefined && parts.first > 32) throw new SpfSyntaxError(`IPv4 CIDR length ${parts.first} is out of range`);
  if (parts.second !== undefined && parts.second > 128) throw new SpfSyntaxError(`IPv6 CIDR length ${parts.second} is out of range`);
  const out: { cidr4?: number; cidr6?: number } = {};
  if (parts.first !== undefined) out.cidr4 = parts.first;
  if (parts.second !== undefined) out.cidr6 = parts.second;
  return out;
}

/** Split "example.com/24//64" into its domain and CIDR parts. */
function splitDomainAndCidr(rest: string): { domain: string; cidr?: string } {
  const slash = rest.indexOf('/');
  if (slash === -1) return { domain: rest };
  return { domain: rest.slice(0, slash), cidr: rest.slice(slash + 1) };
}

export function parseSpfRecord(text: string): SpfRecord {
  const tokens = text.trim().split(/\s+/);
  if (tokens.length === 0 || tokens[0].toLowerCase() !== 'v=spf1') {
    throw new SpfSyntaxError('record does not start with v=spf1');
  }
  const mechanisms: Mechanism[] = [];
  let redirect: string | undefined;
  let exp: string | undefined;

  for (const token of tokens.slice(1)) {
    const modifier = /^(redirect|exp)=(.+)$/i.exec(token);
    if (modifier) {
      const name = modifier[1].toLowerCase();
      if (name === 'redirect') redirect = modifier[2].toLowerCase();
      else exp = modifier[2];
      continue;
    }
    if (/^[A-Za-z][A-Za-z0-9_.-]*=/.test(token)) {
      // Unknown modifier: RFC 7208 says to ignore it.
      continue;
    }
    const match = /^([+\-~?]?)([A-Za-z][A-Za-z0-9_.-]*)(?::(.*))?$/.exec(token);
    if (!match) throw new SpfSyntaxError(`cannot parse "${token}"`);
    const qualifier = (match[1] || '+') as Qualifier;
    const name = match[2].toLowerCase();
    const rest = match[3];

    switch (name) {
      case 'all':
        if (rest !== undefined) throw new SpfSyntaxError('"all" does not take an argument');
        mechanisms.push({ name: 'all', qualifier, raw: token });
        break;
      case 'ip4': {
        if (!rest) throw new SpfSyntaxError('ip4 needs an address');
        const slash = rest.indexOf('/');
        const address = slash === -1 ? rest : rest.slice(0, slash);
        const cidr = slash === -1 ? {} : cidr4Of(rest.slice(slash + 1));
        mechanisms.push({ name: 'ip4', qualifier, value: address, ...cidr, raw: token });
        break;
      }
      case 'ip6': {
        if (!rest) throw new SpfSyntaxError('ip6 needs an address');
        const slash = rest.indexOf('/');
        const address = slash === -1 ? rest : rest.slice(0, slash);
        const cidr = slash === -1 ? {} : cidr6Of(rest.slice(slash + 1));
        mechanisms.push({ name: 'ip6', qualifier, value: address, ...cidr, raw: token });
        break;
      }
      case 'a':
      case 'mx':
      case 'ptr': {
        const { domain, cidr } = splitDomainAndCidr(rest ?? '');
        mechanisms.push({
          name: name as MechanismName,
          qualifier,
          value: domain || undefined,
          ...dualCidr(cidr),
          raw: token,
        });
        break;
      }
      case 'include':
      case 'exists': {
        if (!rest) throw new SpfSyntaxError(`${name} needs a domain`);
        mechanisms.push({ name: name as MechanismName, qualifier, value: rest.toLowerCase(), raw: token });
        break;
      }
      default:
        throw new SpfSyntaxError(`unknown mechanism "${name}"`);
    }
  }
  return { raw: text.trim(), mechanisms, redirect, exp };
}

/**
 * Pick the single SPF record out of a set of TXT answers.
 * Two or more SPF records on one name is a permanent error (RFC 7208 section 4.5).
 */
export function selectSpfRecord(txtRecords: string[][]): { record?: string; multiple: boolean } {
  const candidates = txtRecords
    .map((chunks) => chunks.join(''))
    .map((text) => text.trim())
    .filter((text) => /^v=spf1(\s|$)/i.test(text));
  if (candidates.length === 0) return { multiple: false };
  if (candidates.length > 1) return { multiple: true, record: candidates[0] };
  return { record: candidates[0], multiple: false };
}

export function senderDomain(sender: string): string {
  const address = sender.replace(/^.*<|>.*$/g, '').trim();
  const at = address.lastIndexOf('@');
  return at === -1 ? '' : address.slice(at + 1).toLowerCase().replace(/\.$/, '');
}
