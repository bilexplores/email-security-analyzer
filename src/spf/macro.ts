/**
 * SPF macro expansion, per RFC 7208 section 7.
 *
 * A domain spec may contain macros such as %{d}, %{ir} or %{l1r-}. They are expanded before the
 * domain is used in a DNS query. The macros that are only legal in exp= text (c, r, t) are
 * rejected here, because this tool does not fetch explanations.
 */

import { Buffer } from 'node:buffer';
import { isIpv6, parseIpv6 } from './ip.js';

export class MacroError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MacroError';
  }
}

export interface MacroValues {
  /** The full sender, local-part@domain, with "postmaster" substituted for a missing local-part. */
  sender: string;
  /** The local-part of the sender. */
  local: string;
  /** The domain of the sender. Stays the same through include and redirect. */
  senderDomain: string;
  /** The domain of the record being evaluated, which is what %{d} expands to. */
  domain: string;
  /** The client IP as given. */
  ip: string;
  /** The HELO/EHLO name. */
  helo: string;
  /** The validated domain name for %{p}; when absent, %{p} expands to "unknown". */
  validatedDomain?: string;
}

/**
 * The extra values the exp= text may use (RFC 7208 section 7.2): the client IP as a person would
 * write it, the receiving host and the time of the check. They are not legal in a domain spec.
 */
export interface ExplainContext {
  clientIp: string;
  /** The name of the receiving host, or "unknown" when the checker does not know it. */
  receiver?: string;
  now: Date;
}

const UNRESERVED = /[A-Za-z0-9\-._~]/;
const MAX_DOMAIN_LENGTH = 253;

function urlEscape(value: string): string {
  let out = '';
  for (const byte of Buffer.from(value, 'utf8')) {
    const character = String.fromCharCode(byte);
    out += UNRESERVED.test(character) ? character : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return out;
}

/** IPv6 expands to its 32 nibbles separated by dots, which is what %{ir} needs. */
function macroIp(ip: string): string {
  if (!isIpv6(ip)) return ip;
  const groups = parseIpv6(ip);
  if (!groups) return ip;
  return groups.map((group) => group.toString(16).padStart(4, '0')).join('').split('').join('.');
}

/**
 * Split on any of the delimiters, reverse if asked, keep the right-hand digits, rejoin with dots.
 * Single delimiters split, so a doubled delimiter produces an empty part, as RFC 7208 section 7.3
 * describes.
 */
function applyTransformers(value: string, digits: string, reverse: boolean, delimiters: string): string {
  const separators = delimiters === '' ? '.' : delimiters;
  const pattern = new RegExp(`[${separators.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}]`);
  let parts = value.split(pattern);
  if (reverse) parts = [...parts].reverse();
  if (digits !== '') {
    const count = Number(digits);
    if (count === 0) throw new MacroError('a macro digit transformer must not be zero');
    parts = parts.slice(-count);
  }
  return parts.join('.');
}

/** RFC 7208 section 7.3: an over-long expanded name loses left-hand labels until it fits. */
function truncateDomain(value: string): string {
  if (value.length <= MAX_DOMAIN_LENGTH) return value;
  const labels = value.split('.');
  while (labels.length > 1 && labels.join('.').length > MAX_DOMAIN_LENGTH) labels.shift();
  return labels.join('.');
}

function expandOne(body: string, values: MacroValues, explain?: ExplainContext): string {
  const match = /^([A-Za-z])(\d*)(r?)([.\-+,/_=]*)$/.exec(body);
  if (!match) {
    throw new MacroError(`"${body}" is not a macro letter followed by transformers and delimiters`);
  }
  const [, letterAsWritten, digits, reverseFlag, delimiters] = match;
  const letter = letterAsWritten.toLowerCase();
  const uppercase = letterAsWritten !== letter;

  let value: string;
  switch (letter) {
    case 's':
      value = values.sender;
      break;
    case 'l':
      value = values.local;
      break;
    case 'o':
      value = values.senderDomain;
      break;
    case 'd':
      value = values.domain;
      break;
    case 'i':
      value = macroIp(values.ip);
      break;
    case 'p':
      value = values.validatedDomain ?? 'unknown';
      break;
    case 'v':
      value = isIpv6(values.ip) ? 'ip6' : 'in-addr';
      break;
    case 'h':
      value = values.helo;
      break;
    case 'c':
    case 'r':
    case 't':
      if (!explain) throw new MacroError(`%{${letter}} is only allowed in exp= text, not in a domain spec`);
      if (letter === 'c') value = explain.clientIp;
      else if (letter === 'r') value = explain.receiver ?? 'unknown';
      else value = String(Math.floor(explain.now.getTime() / 1000));
      break;
    default:
      throw new MacroError(`%{${letterAsWritten}} is not an SPF macro`);
  }

  const expanded = applyTransformers(value, digits, reverseFlag === 'r', delimiters);
  return uppercase ? urlEscape(expanded) : expanded;
}

/**
 * Expand every macro in a string. Throws MacroError for anything RFC 7208 calls a permerror.
 * Domain truncation is applied only when the result is used as a domain name.
 */
function expandAll(spec: string, values: MacroValues, explain?: ExplainContext): string {
  let out = '';
  for (let i = 0; i < spec.length; i++) {
    const character = spec[i];
    if (character !== '%') {
      out += character;
      continue;
    }
    const next = spec[i + 1];
    if (next === '%') {
      out += '%';
      i += 1;
      continue;
    }
    if (next === '_') {
      out += ' ';
      i += 1;
      continue;
    }
    if (next === '-') {
      out += '%20';
      i += 1;
      continue;
    }
    if (next !== '{') {
      throw new MacroError(`"%" must be followed by "{", "%", "-" or "_", not "${next ?? 'the end of the spec'}"`);
    }
    const close = spec.indexOf('}', i + 2);
    if (close === -1) throw new MacroError('a macro is missing its closing "}"');
    out += expandOne(spec.slice(i + 2, close), values, explain);
    i = close;
  }
  return out;
}

/** Expand a domain spec, including the 253-character truncation RFC 7208 section 7.3 requires. */
export function expandMacros(spec: string, values: MacroValues, explain?: ExplainContext): string {
  return truncateDomain(expandAll(spec, values, explain));
}

/** Expand exp= explanation text, which is a message rather than a domain name. */
export function expandExplanation(text: string, values: MacroValues, explain?: ExplainContext): string {
  return expandAll(text, values, explain);
}

/** True when a domain spec contains a macro, so callers can skip the work when it cannot. */
export function hasMacro(spec: string): boolean {
  return spec.includes('%');
}
