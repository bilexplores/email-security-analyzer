import { Buffer } from 'node:buffer';
import { createHash, createPublicKey, timingSafeEqual, verify as verifySignature, constants, type KeyObject } from 'node:crypto';
import type { Header, ParsedMessage } from '../raw/parse.js';
import type { Resolver } from '../dns/resolver.js';
import { DnsTemporaryError } from '../dns/resolver.js';
import type { DkimResult } from '../types.js';
import { canonicalizeBody, canonicalizeHeader } from './canonicalize.js';

export interface DkimOptions {
  resolver: Resolver;
  /** Verification time, for the x= expiration tag. Defaults to now. */
  now?: Date;
}

class DkimError extends Error {
  constructor(
    message: string,
    readonly kind: 'permerror' | 'fail',
  ) {
    super(message);
    this.name = 'DkimError';
  }
}

type HashName = 'sha256' | 'sha1';
type KeyKind = 'rsa' | 'ed25519';

interface SignatureTags {
  [name: string]: string;
}

/** Parse a DKIM tag list ("v=1; a=rsa-sha256; ..."), removing folding whitespace inside base64 values. */
export function parseDkimTags(value: string): SignatureTags {
  const tags: SignatureTags = {};
  for (const segment of value.split(';')) {
    const eq = segment.indexOf('=');
    if (eq <= 0) continue;
    const name = segment.slice(0, eq).trim().toLowerCase();
    if (!name) continue;
    const raw = segment.slice(eq + 1).trim();
    tags[name] = name === 'b' || name === 'bh' || name === 'p' ? raw.replace(/\s+/g, '') : raw.replace(/\s+/g, ' ');
  }
  return tags;
}

/** t= and x= are unsigned decimal seconds since the epoch (RFC 6376 section 3.5). */
function parseTimestampTag(value: string | undefined, name: 't' | 'x'): number | undefined {
  if (value === undefined || value === '') return undefined;
  if (!/^\d+$/.test(value)) {
    throw new DkimError(`The ${name}= tag "${value}" is not a whole number of seconds since the epoch.`, 'permerror');
  }
  const seconds = Number(value);
  if (!Number.isSafeInteger(seconds)) {
    throw new DkimError(`The ${name}= tag "${value}" is out of range.`, 'permerror');
  }
  return seconds;
}

/** Remove the value of the b= tag, as required before hashing the DKIM-Signature header itself. */
export function stripSignatureValue(rawValue: string): string {
  return rawValue.replace(/(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*/i, (_match, separator: string, key: string) => `${separator}${key}`);
}

function buildHeaderInput(
  message: ParsedMessage,
  signingHeader: Header,
  signedHeaderNames: string[],
  mode: 'simple' | 'relaxed',
): Buffer {
  const buckets = new Map<string, Header[]>();
  for (const header of message.headers) {
    const key = header.name.toLowerCase();
    if (key === 'dkim-signature') continue;
    const list = buckets.get(key) ?? [];
    list.push(header);
    buckets.set(key, list);
  }

  const used = new Map<string, number>();
  const chunks: Buffer[] = [];
  for (const name of signedHeaderNames) {
    const list = buckets.get(name) ?? [];
    const taken = used.get(name) ?? 0;
    used.set(name, taken + 1);
    const picked = list[list.length - 1 - taken];
    if (!picked) {
      throw new DkimError(`header "${name}" is listed in h= but does not exist in the message`, 'fail');
    }
    chunks.push(canonicalizeHeader(picked.name, picked.rawValue, mode));
  }
  // RFC 6376 section 3.7: the DKIM-Signature header is hashed without a trailing CRLF.
  const signatureHeader = canonicalizeHeader(signingHeader.name, stripSignatureValue(signingHeader.rawValue), mode);
  chunks.push(signatureHeader.subarray(0, signatureHeader.length - 2));
  return Buffer.concat(chunks);
}

function buildPublicKey(kind: KeyKind, base64Der: string): KeyObject {
  const der = Buffer.from(base64Der, 'base64');
  if (kind === 'ed25519') {
    // p= holds the raw 32-byte key; wrap it in a SubjectPublicKeyInfo header.
    const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
    return createPublicKey({ key: Buffer.concat([spkiPrefix, der]), format: 'der', type: 'spki' });
  }
  const body = der.toString('base64').match(/.{1,64}/g)?.join('\n') ?? '';
  return createPublicKey(`-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`);
}

interface KeyRecord {
  key: KeyKind;
  der: string;
  hashes?: string[];
  testing: boolean;
}

async function fetchKeyRecord(
  resolver: Resolver,
  selector: string,
  domain: string,
): Promise<{ key?: KeyRecord; error?: { kind: 'permerror' | 'temperror'; message: string } }> {
  const name = `${selector}._domainkey.${domain}`;
  let answers: string[][];
  try {
    answers = await resolver.txt(name);
  } catch (error) {
    if (error instanceof DnsTemporaryError) {
      return { error: { kind: 'temperror', message: `DNS lookup for ${name} failed temporarily (${error.code}).` } };
    }
    throw error;
  }
  const records = answers.map((chunks) => chunks.join('').trim()).filter((text) => text.length > 0);
  if (records.length === 0) {
    return { error: { kind: 'permerror', message: `No DKIM public key found at ${name}.` } };
  }
  for (const record of records) {
    const tags = parseDkimTags(record);
    if (tags.v && tags.v !== 'DKIM1') continue;
    if (!('p' in tags)) continue;
    if (tags.p === '') {
      return { error: { kind: 'permerror', message: `The DKIM key at ${name} has been revoked (empty p=).` } };
    }
    const key = (tags.k ?? 'rsa').toLowerCase() as KeyKind;
    if (key !== 'rsa' && key !== 'ed25519') continue;
    return {
      key: {
        key,
        der: tags.p,
        hashes: tags.h ? tags.h.toLowerCase().split(':').map((h) => h.trim()) : undefined,
        testing: (tags.t ?? '').split(':').includes('y'),
      },
    };
  }
  return { error: { kind: 'permerror', message: `No usable DKIM key found at ${name}.` } };
}

async function verifyOne(message: ParsedMessage, header: Header, resolver: Resolver, now: Date): Promise<DkimResult> {
  const tags = parseDkimTags(header.rawValue.replace(/\r?\n[ \t]+/g, ' '));
  const signedHeaderNames = (tags.h ?? '')
    .split(':')
    .map((name) => name.trim().toLowerCase())
    .filter(Boolean);

  const result: DkimResult = {
    status: 'none',
    domain: (tags.d ?? '').toLowerCase(),
    selector: tags.s ?? '',
    algorithm: tags.a ?? '',
    canonicalization: tags.c ?? 'simple/simple',
    bodyHashMatch: false,
    signatureValid: false,
    signedHeaders: signedHeaderNames,
    errors: [],
    explanation: '',
  };

  const fail = (status: DkimResult['status'], message: string): DkimResult => {
    result.status = status;
    result.errors.push(message);
    result.explanation = message;
    return result;
  };

  if (tags.v !== '1') return fail('permerror', `Unsupported DKIM version "${tags.v ?? ''}".`);
  for (const required of ['a', 'b', 'bh', 'd', 'h', 's']) {
    if (!tags[required]) return fail('permerror', `DKIM-Signature is missing the required ${required}= tag.`);
  }

  const [keyKindRaw, hashRaw] = (tags.a ?? '').toLowerCase().split('-');
  const keyKind = keyKindRaw as KeyKind;
  if ((keyKind !== 'rsa' && keyKind !== 'ed25519') || (hashRaw !== 'sha256' && hashRaw !== 'sha1')) {
    return fail('permerror', `Unsupported DKIM algorithm "${tags.a}".`);
  }
  const hashName: HashName = hashRaw;
  if (keyKind === 'ed25519' && hashName !== 'sha256') {
    return fail('permerror', 'Ed25519 signatures must use sha256.');
  }

  const canonicalization = (tags.c ?? 'simple/simple').toLowerCase().split('/');
  const headerMode = canonicalization[0] === 'relaxed' ? 'relaxed' : 'simple';
  const bodyMode = (canonicalization[1] ?? 'simple') === 'relaxed' ? 'relaxed' : 'simple';
  if (canonicalization[0] !== 'simple' && canonicalization[0] !== 'relaxed') {
    return fail('permerror', `Unsupported header canonicalization "${canonicalization[0]}".`);
  }
  if (canonicalization[1] && canonicalization[1] !== 'simple' && canonicalization[1] !== 'relaxed') {
    return fail('permerror', `Unsupported body canonicalization "${canonicalization[1]}".`);
  }
  result.canonicalization = `${headerMode}/${bodyMode}`;

  let signedAt: number | undefined;
  let expiresAt: number | undefined;
  try {
    signedAt = parseTimestampTag(tags.t, 't');
    expiresAt = parseTimestampTag(tags.x, 'x');
  } catch (error) {
    if (error instanceof DkimError) return fail(error.kind, error.message);
    throw error;
  }
  if (signedAt !== undefined) result.signedAt = new Date(signedAt * 1000).toISOString();
  if (expiresAt !== undefined) result.expiresAt = new Date(expiresAt * 1000).toISOString();
  if (signedAt !== undefined && expiresAt !== undefined && expiresAt < signedAt) {
    return fail('permerror', `The signature expires (x=${expiresAt}) before it was made (t=${signedAt}).`);
  }

  if (tags.i) {
    const identityDomain = tags.i.slice(tags.i.lastIndexOf('@') + 1).toLowerCase();
    if (identityDomain && !(identityDomain === result.domain || identityDomain.endsWith(`.${result.domain}`))) {
      return fail('permerror', `The i= domain "${identityDomain}" is not the d= domain or a subdomain of it.`);
    }
  }

  // Body hash.
  let body = canonicalizeBody(message.body, bodyMode);
  if (tags.l !== undefined && tags.l !== '') {
    const length = Number(tags.l);
    if (!Number.isInteger(length) || length < 0) return fail('permerror', `Invalid l= value "${tags.l}".`);
    body = body.subarray(0, Math.min(length, body.length));
  }
  const computedBodyHash = createHash(hashName).update(body).digest();
  const expectedBodyHash = Buffer.from(tags.bh, 'base64');
  result.bodyHashMatch =
    computedBodyHash.length === expectedBodyHash.length && timingSafeEqual(computedBodyHash, expectedBodyHash);
  if (!result.bodyHashMatch) {
    result.errors.push('body hash mismatch');
    return fail('fail', 'The body hash does not match: the body was changed after the message was signed.');
  }

  // Public key.
  const keyLookup = await fetchKeyRecord(resolver, result.selector, result.domain);
  if (keyLookup.error) return fail(keyLookup.error.kind, keyLookup.error.message);
  const keyRecord = keyLookup.key!;
  result.keyType = keyRecord.key;
  if (keyRecord.hashes && !keyRecord.hashes.includes(hashName)) {
    return fail('permerror', `The published key does not allow the ${hashName} hash.`);
  }
  if (keyRecord.key !== keyKind) {
    return fail('fail', `The signature says ${keyKind} but the published key is ${keyRecord.key}.`);
  }

  let publicKey: KeyObject;
  try {
    publicKey = buildPublicKey(keyRecord.key, keyRecord.der);
    result.keyBits = publicKey.asymmetricKeyDetails?.modulusLength;
  } catch (error) {
    return fail('permerror', `The published DKIM key could not be parsed: ${(error as Error).message}`);
  }

  // Header hash and signature.
  let headerInput: Buffer;
  try {
    headerInput = buildHeaderInput(message, header, signedHeaderNames, headerMode);
  } catch (error) {
    if (error instanceof DkimError) return fail(error.kind, error.message);
    throw error;
  }

  const signature = Buffer.from(tags.b, 'base64');
  try {
    result.signatureValid =
      keyKind === 'ed25519'
        ? verifySignature(null, headerInput, publicKey, signature)
        : verifySignature(hashName, headerInput, { key: publicKey, padding: constants.RSA_PKCS1_PADDING }, signature);
  } catch (error) {
    result.errors.push(`signature check failed: ${(error as Error).message}`);
  }

  if (!result.signatureValid) {
    result.errors.push('signature mismatch');
    return fail(
      'fail',
      `The signature does not verify against the key published at ${result.selector}._domainkey.${result.domain}.`,
    );
  }

  if (expiresAt !== undefined && now.getTime() >= expiresAt * 1000) {
    return fail(
      'fail',
      `The signature is valid but it expired on ${new Date(expiresAt * 1000).toISOString()}; RFC 6376 says a verifier must not treat it as valid after that time.`,
    );
  }

  result.status = 'pass';
  const testing = keyRecord.testing ? ' The domain marks this key as testing (t=y).' : '';
  result.explanation = `The DKIM signature from ${result.domain} (selector ${result.selector}) is valid: the body hash matches and the ${keyKind === 'ed25519' ? 'Ed25519' : 'RSA'} signature over ${signedHeaderNames.length} signed headers verifies.${testing}`;
  return result;
}

/** Verify every DKIM-Signature header in the message. Returns [] when the message is unsigned. */
export async function verifyDkim(message: ParsedMessage, options: DkimOptions): Promise<DkimResult[]> {
  const signatures = message.headers.filter((header) => header.name.toLowerCase() === 'dkim-signature');
  const results: DkimResult[] = [];
  for (const header of signatures) {
    results.push(await verifyOne(message, header, options.resolver, options.now ?? new Date()));
  }
  return results;
}
